import { useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { AlertCircle, CheckCircle2, ExternalLink } from 'lucide-react';
import { apiRequest } from '../../lib/api';
import { StatusBadge } from '../../components/StatusBadge';
import { Button, Card, CardContent, CardHeader } from '../../components/ui';
import { resolveAddonIcon } from './iconMap';
import { UI_MANIFEST_QUERY_KEY } from './ExtensionRegistry';
import type {
  DeclarativeActionSpec,
  DeclarativeFieldItem,
  DeclarativeStatItem,
  DeclarativeTableSpec,
  DeclarativeViewSchema,
  SlotContext,
  UISlotContribution,
} from './types';

const ADDON_ID_RE = /^[a-z0-9][a-z0-9-]{1,47}$/;
const SCHEME_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:/;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;

export interface EndpointValidationResult {
  valid: boolean;
  resolvedUrl?: string;
  reason?: string;
}

/**
 * Fail-closed validator ensuring declarative schema action endpoints ONLY target
 * same-origin `/api/v1/addons/<addonId>/...` paths without traversal or scheme injection.
 */
export function validateAddonActionEndpoint(
  rawEndpoint: string,
  addonId: string,
): EndpointValidationResult {
  if (!ADDON_ID_RE.test(addonId)) {
    return { valid: false, reason: 'Invalid addon identifier.' };
  }
  const trimmed = rawEndpoint.trim();
  if (!trimmed) {
    return { valid: false, reason: 'Action endpoint must not be empty.' };
  }
  if (CONTROL_CHAR_RE.test(trimmed) || trimmed.includes('\\')) {
    return { valid: false, reason: 'Action endpoint contains forbidden characters.' };
  }
  if (trimmed.startsWith('//') || SCHEME_RE.test(trimmed)) {
    return { valid: false, reason: 'External or schemed action URLs are blocked.' };
  }
  if (!trimmed.startsWith('/')) {
    return { valid: false, reason: 'Action endpoint must be a relative path starting with /.' };
  }

  const basePrefix = `/api/v1/addons/${addonId}/`;
  const candidate = trimmed.startsWith('/api/v1/addons/')
    ? trimmed
    : `/api/v1/addons/${addonId}${trimmed}`;

  const [pathOnly] = candidate.split(/[?#]/, 1);
  const decodedForms: string[] = [pathOnly];
  let current = pathOnly;
  const MAX_DECODE_ROUNDS = 4;
  for (let i = 0; i < MAX_DECODE_ROUNDS; i += 1) {
    let next: string;
    try {
      next = decodeURIComponent(current);
    } catch {
      return { valid: false, reason: 'Action endpoint contains invalid percent-encoding.' };
    }
    if (next === current) break;
    decodedForms.push(next);
    current = next;
  }

  // Fail closed if percent-encoding has not converged to a fixed point.
  try {
    if (decodeURIComponent(current) !== current) {
      return {
        valid: false,
        reason: 'Action endpoint contains excessive nested percent-encoding.',
      };
    }
  } catch {
    return { valid: false, reason: 'Action endpoint contains invalid percent-encoding.' };
  }

  for (const checkPath of decodedForms) {
    if (
      CONTROL_CHAR_RE.test(checkPath) ||
      checkPath.includes('\\') ||
      checkPath.includes('//')
    ) {
      return { valid: false, reason: 'Action endpoint failed safety normalization.' };
    }
    const segments = checkPath.split('/');
    if (segments.some((seg) => seg === '..' || seg === '.')) {
      return { valid: false, reason: 'Path traversal segments are forbidden.' };
    }
    if (!checkPath.startsWith(basePrefix) || checkPath.length <= basePrefix.length) {
      return {
        valid: false,
        reason: `Action endpoint must stay strictly inside ${basePrefix}.`,
      };
    }
    const relSub = checkPath.slice(basePrefix.length).replace(/\/+$/, '').toLowerCase();
    if (relSub === 'enable' || relSub === 'disable') {
      return {
        valid: false,
        reason: 'Reserved addon lifecycle endpoints (/enable, /disable) cannot be invoked via schema actions.',
      };
    }
  }

  try {
    const parsed = new URL(candidate, 'https://panel.local');
    if (parsed.origin !== 'https://panel.local' || !parsed.pathname.startsWith(basePrefix)) {
      return { valid: false, reason: 'Action endpoint resolved outside same-origin addon API.' };
    }
  } catch {
    return { valid: false, reason: 'Malformed action endpoint URL.' };
  }

  return { valid: true, resolvedUrl: candidate };
}

/**
 * Validates safe same-origin in-app navigation paths for declarative navigation buttons.
 * Enforces fixed-point percent-decoding convergence and blocks scheme, backslash,
 * protocol-relative, control-char, and dot-traversal smuggling.
 */
export function isSafeInAppPath(rawPath: string): boolean {
  const trimmed = rawPath.trim();
  if (!trimmed || !trimmed.startsWith('/') || trimmed.startsWith('//')) return false;
  if (SCHEME_RE.test(trimmed) || CONTROL_CHAR_RE.test(trimmed) || trimmed.includes('\\')) {
    return false;
  }

  const [pathOnly] = trimmed.split(/[?#]/, 1);
  const decodedForms: string[] = [pathOnly];
  let current = pathOnly;
  const MAX_DECODE_ROUNDS = 4;
  for (let i = 0; i < MAX_DECODE_ROUNDS; i += 1) {
    let next: string;
    try {
      next = decodeURIComponent(current);
    } catch {
      return false;
    }
    if (next === current) break;
    decodedForms.push(next);
    current = next;
  }

  try {
    if (decodeURIComponent(current) !== current) {
      return false;
    }
  } catch {
    return false;
  }

  for (const checkPath of decodedForms) {
    if (
      !checkPath.startsWith('/') ||
      checkPath.startsWith('//') ||
      SCHEME_RE.test(checkPath) ||
      CONTROL_CHAR_RE.test(checkPath) ||
      checkPath.includes('\\') ||
      checkPath.includes('//')
    ) {
      return false;
    }
    const segments = checkPath.split('/');
    if (segments.some((s) => s === '..' || s === '.')) {
      return false;
    }
  }

  try {
    const parsed = new URL(trimmed, 'https://panel.local');
    if (parsed.origin !== 'https://panel.local' || !parsed.pathname.startsWith('/') || parsed.pathname.startsWith('//')) {
      return false;
    }
  } catch {
    return false;
  }

  return true;
}

function formatCellValue(value: string | number | boolean | null | undefined): string {
  if (value === null || value === undefined) return '—';
  if (typeof value === 'boolean') return value ? 'Yes' : 'No';
  return String(value);
}

function badgeToneToStatus(tone?: string, explicitStatus?: string): string {
  if (explicitStatus && explicitStatus.trim()) return explicitStatus.trim();
  switch (tone?.toLowerCase()) {
    case 'success':
      return 'healthy';
    case 'warning':
      return 'warning';
    case 'danger':
    case 'error':
      return 'failed';
    case 'info':
      return 'info';
    default:
      return 'inactive';
  }
}

function extractFields(schema: DeclarativeViewSchema): DeclarativeFieldItem[] {
  if (Array.isArray(schema.fields)) {
    return schema.fields.filter(
      (f): f is DeclarativeFieldItem =>
        Boolean(f && typeof f === 'object' && typeof f.label === 'string'),
    );
  }
  return [];
}

function extractStats(schema: DeclarativeViewSchema): DeclarativeStatItem[] {
  if (Array.isArray(schema.stats)) {
    return schema.stats.filter(
      (s): s is DeclarativeStatItem =>
        Boolean(s && typeof s === 'object' && typeof s.label === 'string'),
    );
  }
  return [];
}

function extractTable(schema: DeclarativeViewSchema): DeclarativeTableSpec | null {
  const t = schema.table;
  if (
    t &&
    typeof t === 'object' &&
    Array.isArray(t.columns) &&
    t.columns.length > 0 &&
    Array.isArray(t.rows)
  ) {
    return t;
  }
  return null;
}

function extractActions(schema: DeclarativeViewSchema): DeclarativeActionSpec[] {
  if (Array.isArray(schema.actions)) {
    return schema.actions.filter(
      (a): a is DeclarativeActionSpec =>
        Boolean(a && typeof a === 'object' && typeof a.label === 'string' && a.label.trim()),
    );
  }
  return [];
}

export interface SchemaAddonViewProps {
  addonId: string;
  contribution: UISlotContribution;
  schema: DeclarativeViewSchema;
  context?: SlotContext;
  onNavigatePath?: (path: string) => void;
}

interface ActionFeedback {
  tone: 'success' | 'error';
  message: string;
}

/**
 * Safe declarative JSON-schema UI renderer for addons that contribute structured UI
 * without shipping custom JavaScript. Never uses dangerouslySetInnerHTML.
 */
export function SchemaAddonView({
  addonId,
  contribution,
  schema,
  context,
  onNavigatePath,
}: SchemaAddonViewProps) {
  const queryClient = useQueryClient();
  const [pendingActionKey, setPendingActionKey] = useState<string | null>(null);
  const [confirmingKey, setConfirmingKey] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<ActionFeedback | null>(null);

  const Icon = resolveAddonIcon(contribution.icon);
  const title =
    typeof schema.title === 'string' && schema.title.trim()
      ? schema.title.trim()
      : contribution.title;
  const description =
    typeof schema.description === 'string' && schema.description.trim()
      ? schema.description.trim()
      : typeof schema.subtitle === 'string' && schema.subtitle.trim()
        ? schema.subtitle.trim()
        : undefined;

  const stats = extractStats(schema);
  const fields = extractFields(schema);
  const table = extractTable(schema);
  const actions = extractActions(schema);
  const badges = Array.isArray(schema.badges)
    ? schema.badges.filter((b): b is string => typeof b === 'string' && b.trim().length > 0)
    : [];
  const wizardProviderId =
    contribution.slot === 'wizard.app_types' &&
    typeof schema.provider_id === 'string' &&
    schema.provider_id.trim()
      ? schema.provider_id.trim()
      : null;
  const navigate = onNavigatePath ?? context?.onNavigatePath;

  const executeAction = async (action: DeclarativeActionSpec, actionKey: string) => {
    setFeedback(null);
    setConfirmingKey(null);

    if (action.path && !action.endpoint) {
      if (!isSafeInAppPath(action.path)) {
        setFeedback({
          tone: 'error',
          message: 'Blocked unsafe navigation path declared by addon.',
        });
        return;
      }
      navigate?.(action.path);
      return;
    }

    if (!action.endpoint) {
      setFeedback({
        tone: 'error',
        message: 'Action is missing a valid endpoint.',
      });
      return;
    }

    const method = (action.method ?? 'POST').toUpperCase();
    if (method !== 'GET' && method !== 'POST') {
      setFeedback({
        tone: 'error',
        message: `Blocked unsupported HTTP method "${method}". Only GET and POST are permitted.`,
      });
      return;
    }

    const validation = validateAddonActionEndpoint(action.endpoint, addonId);
    if (!validation.valid || !validation.resolvedUrl) {
      setFeedback({
        tone: 'error',
        message: validation.reason ?? 'Blocked unsafe addon action endpoint.',
      });
      return;
    }

    setPendingActionKey(actionKey);
    try {
      const payload =
        method === 'POST'
          ? {
              ...(action.body ?? {}),
              ...(context?.appId ? { app_id: context.appId } : {}),
            }
          : undefined;

      const res = await apiRequest<Record<string, unknown> | undefined>(
        validation.resolvedUrl,
        {
          method,
          body: payload,
          noStore: true,
        },
      );

      // Immediately invalidate addon & UI manifest caches plus any declared custom keys.
      const keysToInvalidate: Array<readonly unknown[]> = [
        ['addons'],
        UI_MANIFEST_QUERY_KEY,
      ];
      if (Array.isArray(action.invalidate_keys)) {
        for (const k of action.invalidate_keys) {
          if (typeof k === 'string' && k.trim()) {
            keysToInvalidate.push([k.trim()]);
          } else if (Array.isArray(k) && k.length > 0) {
            keysToInvalidate.push(k);
          }
        }
      }
      await Promise.all(
        keysToInvalidate.map((queryKey) => queryClient.invalidateQueries({ queryKey })),
      );

      const responseMsg =
        res && typeof res === 'object' && typeof res.message === 'string' && res.message.trim()
          ? res.message.trim()
          : `${action.label} completed.`;
      setFeedback({ tone: 'success', message: responseMsg });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Addon action failed.';
      setFeedback({ tone: 'error', message: msg });
    } finally {
      setPendingActionKey(null);
    }
  };

  // Compact single-stat health card layout for dashboard.health_cards slot
  if (
    contribution.slot === 'dashboard.health_cards' &&
    stats.length === 1 &&
    fields.length === 0 &&
    !table &&
    actions.length === 0 &&
    badges.length === 0
  ) {
    const stat = stats[0];
    return (
      <Card
        padded={false}
        className="p-5"
        data-testid={`schema-addon-view-${contribution.id}`}
      >
        <div className="flex items-center justify-between gap-2">
          <div className="text-xs font-medium text-[var(--hp-text-secondary)]">
            {stat.label || title}
          </div>
          {stat.status && (
            <StatusBadge
              status={stat.status}
              label={stat.badge}
            />
          )}
        </div>
        <div className="hp-num mt-2 text-2xl font-semibold tracking-tight text-[var(--hp-text-strong)]">
          {formatCellValue(stat.value)}
        </div>
        {stat.hint && (
          <div className="mt-2 text-xs text-[var(--hp-text-secondary)]">{stat.hint}</div>
        )}
      </Card>
    );
  }

  return (
    <Card data-testid={`schema-addon-view-${contribution.id}`}>
      <CardHeader
        icon={
          <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-[var(--hp-border)] bg-[var(--hp-elevated)] text-[var(--hp-text-secondary)]">
            <Icon className="h-3.5 w-3.5" aria-hidden="true" />
          </div>
        }
        title={title}
        description={description}
        badge={
          schema.badge ? (
            <StatusBadge
              status={badgeToneToStatus(schema.badge.tone, schema.badge.status)}
              label={schema.badge.label}
            />
          ) : undefined
        }
      />

      <CardContent className="space-y-4">
        {/* Optional Capability / Feature Badges */}
        {badges.length > 0 && (
          <div className="flex flex-wrap gap-1.5">
            {badges.map((badgeLabel) => (
              <span
                key={badgeLabel}
                className="rounded-md border border-[var(--hp-border)] bg-[var(--hp-elevated)] px-2 py-0.5 text-[11px] font-medium text-[var(--hp-text-secondary)]"
              >
                {badgeLabel}
              </span>
            ))}
          </div>
        )}

        {/* Stat Cards Grid */}
        {stats.length > 0 && (
          <div
            className={`grid gap-3 ${
              stats.length === 1
                ? 'grid-cols-1'
                : stats.length === 2
                  ? 'sm:grid-cols-2'
                  : 'sm:grid-cols-2 lg:grid-cols-3'
            }`}
          >
            {stats.map((stat, idx) => (
              <div
                key={`${stat.label}-${idx}`}
                className="rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-3.5"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-medium text-[var(--hp-text-secondary)]">
                    {stat.label}
                  </span>
                  {stat.status && (
                    <StatusBadge status={stat.status} label={stat.badge} />
                  )}
                </div>
                <div className="hp-num mt-1.5 text-lg font-semibold text-[var(--hp-text-strong)]">
                  {formatCellValue(stat.value)}
                </div>
                {stat.hint && (
                  <p className="mt-1 text-xs text-[var(--hp-text-secondary)]">{stat.hint}</p>
                )}
              </div>
            ))}
          </div>
        )}

        {/* Key-Value Table */}
        {fields.length > 0 && (
          <dl className="divide-y divide-[var(--hp-border)] rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)]/60 text-xs">
            {fields.map((field, idx) => (
              <div
                key={`${field.label}-${idx}`}
                className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5"
              >
                <dt className="text-[var(--hp-text-secondary)]">{field.label}</dt>
                <dd
                  className={`font-medium text-[var(--hp-text-strong)] ${
                    field.mono ? 'hp-num font-mono' : ''
                  }`}
                >
                  {field.status ? (
                    <StatusBadge
                      status={field.status}
                      label={formatCellValue(field.value)}
                    />
                  ) : (
                    formatCellValue(field.value)
                  )}
                </dd>
              </div>
            ))}
          </dl>
        )}

        {/* Structured Data Table */}
        {table && (
          <div className="overflow-x-auto rounded-xl border border-[var(--hp-border)]">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[var(--hp-border)] bg-[var(--hp-elevated)] text-[var(--hp-text-secondary)]">
                  {table.columns.map((col) => (
                    <th key={col.key} className="px-3.5 py-2.5 font-medium">
                      {col.label}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--hp-border)]">
                {table.rows.length === 0 ? (
                  <tr>
                    <td
                      colSpan={table.columns.length}
                      className="px-3.5 py-6 text-center text-[var(--hp-text-secondary)]"
                    >
                      {typeof schema.empty_message === 'string' && schema.empty_message
                        ? schema.empty_message
                        : 'No items available.'}
                    </td>
                  </tr>
                ) : (
                  table.rows.map((row, rowIdx) => (
                    <tr
                      key={rowIdx}
                      className="transition-colors hover:bg-[var(--hp-elevated)]/60"
                    >
                      {table.columns.map((col) => {
                        const cellVal =
                          row &&
                          typeof row === 'object' &&
                          Object.prototype.hasOwnProperty.call(row, col.key)
                            ? row[col.key]
                            : undefined;
                        return (
                          <td
                            key={col.key}
                            className={`px-3.5 py-2.5 text-[var(--hp-text)] ${
                              col.mono ? 'hp-num font-mono' : ''
                            }`}
                          >
                            {formatCellValue(cellVal)}
                          </td>
                        );
                      })}
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        )}

        {/* Safe Action Feedback Banner */}
        {feedback && (
          <div
            role="status"
            data-testid="schema-addon-feedback"
            className={`flex items-start gap-2 rounded-lg border px-3 py-2 text-xs ${
              feedback.tone === 'success'
                ? 'border-emerald-500/25 bg-emerald-500/10 text-[var(--hp-text-strong)]'
                : 'border-rose-500/25 bg-rose-500/10 text-[var(--hp-text-strong)]'
            }`}
          >
            {feedback.tone === 'success' ? (
              <CheckCircle2
                className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-500"
                aria-hidden="true"
              />
            ) : (
              <AlertCircle
                className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-500"
                aria-hidden="true"
              />
            )}
            <span>{feedback.message}</span>
          </div>
        )}

        {/* Wizard App Type Selection Action */}
        {wizardProviderId && context?.onSelectProvider && (
          <div className="flex items-center justify-end border-t border-[var(--hp-border)] pt-3">
            <Button
              size="xs"
              variant="secondary"
              onClick={() => context.onSelectProvider?.(wizardProviderId)}
            >
              Use {title}
            </Button>
          </div>
        )}

        {/* Safe Action Buttons */}
        {actions.length > 0 && (
          <div className="flex flex-wrap items-center gap-2 border-t border-[var(--hp-border)] pt-3.5">
            {actions.map((action, idx) => {
              const key = action.id ?? `${action.label}-${idx}`;
              const isPending = pendingActionKey === key;
              const isConfirming = confirmingKey === key;

              if (isConfirming) {
                return (
                  <div
                    key={key}
                    className="flex flex-wrap items-center gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-1.5 text-xs"
                  >
                    <span className="text-[var(--hp-text-strong)]">
                      {action.confirm || `Confirm ${action.label}?`}
                    </span>
                    <Button
                      size="xs"
                      variant={action.variant === 'danger' ? 'danger' : 'primary'}
                      loading={isPending}
                      onClick={() => void executeAction(action, key)}
                    >
                      Confirm
                    </Button>
                    <Button
                      size="xs"
                      variant="ghost"
                      disabled={isPending}
                      onClick={() => setConfirmingKey(null)}
                    >
                      Cancel
                    </Button>
                  </div>
                );
              }

              return (
                <Button
                  key={key}
                  size="xs"
                  variant={action.variant ?? 'secondary'}
                  loading={isPending}
                  disabled={pendingActionKey !== null && !isPending}
                  rightIcon={
                    action.path && !action.endpoint ? (
                      <ExternalLink className="h-3 w-3" aria-hidden="true" />
                    ) : undefined
                  }
                  onClick={() => {
                    if (action.confirm) {
                      setConfirmingKey(key);
                      return;
                    }
                    void executeAction(action, key);
                  }}
                >
                  {action.label}
                </Button>
              );
            })}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
