import { useMemo, useState } from 'react';
import { CheckCircle2, KeyRound, Lock, Package, Terminal } from 'lucide-react';
import { Button, CopyField, Drawer } from '../../components/ui';

export interface AddonInstallDrawerProps {
  open: boolean;
  onClose: () => void;
}

const INPUT_CLASS =
  'w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-2 text-xs text-[var(--hp-text-strong)] placeholder:text-[var(--hp-text-muted)] focus:border-[var(--hp-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--hp-ring)]';

function shellQuote(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return '';
  if (/^[a-zA-Z0-9._/:@-]+$/.test(trimmed)) return trimmed;
  return `'${trimmed.replace(/'/g, "'\\''")}'`;
}

/**
 * Calm slide-over guide & command generator for verifying and installing signed
 * Tier-2 (out-of-process / WASM) addon bundles via the `panel-addon` CLI.
 */
export function AddonInstallDrawer({ open, onClose }: AddonInstallDrawerProps) {
  const [bundlePath, setBundlePath] = useState('/opt/hosting-panel/bundles/addon.tar.gz');
  const [keyId, setKeyId] = useState('release-ed25519-2026');
  const [enableImmediately, setEnableImmediately] = useState(true);

  const verifyCommand = useMemo(() => {
    const bundle = shellQuote(bundlePath || '/path/to/addon.tar.gz');
    const keyFlag = keyId.trim() ? ` --key-id ${shellQuote(keyId)}` : '';
    return `panel-addon verify --bundle ${bundle} --algorithm ed25519${keyFlag}`;
  }, [bundlePath, keyId]);

  const installCommand = useMemo(() => {
    const bundle = shellQuote(bundlePath || '/path/to/addon.tar.gz');
    const keyFlag = keyId.trim() ? ` --key-id ${shellQuote(keyId)}` : '';
    const enableFlag = enableImmediately ? ' --enable' : '';
    return `panel-addon install ${bundle} --verify-ed25519${keyFlag}${enableFlag}`;
  }, [bundlePath, keyId, enableImmediately]);

  return (
    <Drawer
      open={open}
      onClose={onClose}
      title="Install Signed Addon Bundle"
      description="Verify Ed25519 signatures and register Tier-2 out-of-process or WASM extensions safely."
      widthClassName="max-w-lg"
      footer={
        <Button variant="secondary" size="sm" onClick={onClose}>
          Done
        </Button>
      }
    >
      <div className="space-y-6" data-testid="addon-install-drawer">
        {/* Ed25519 Signature Verification Callout */}
        <div className="flex items-start gap-3 rounded-xl border border-[var(--hp-accent-border)] bg-[var(--hp-accent-soft)] p-4">
          <Lock
            className="mt-0.5 h-4 w-4 shrink-0 text-[var(--hp-accent-text)]"
            aria-hidden="true"
          />
          <div className="space-y-1 text-xs">
            <div className="font-semibold text-[var(--hp-text-strong)]">
              Ed25519 + SHA-256 Signature Verification Required
            </div>
            <p className="leading-relaxed text-[var(--hp-text-secondary)]">
              External Tier-2 addons must ship a canonical manifest signed with a trusted Ed25519
              key using domain-separated digest{' '}
              <code className="rounded bg-[var(--hp-surface)] px-1 py-0.5 font-mono text-[11px] text-[var(--hp-text-strong)]">
                hosting-panel-addon-v1:&lt;sha256&gt;
              </code>
              . Unsigned external bundles are rejected fail-closed.
            </p>
          </div>
        </div>

        {/* Interactive Command Builder */}
        <div className="space-y-4">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-[var(--hp-text-secondary)]">
            <Package className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Bundle Parameters</span>
          </div>

          <div className="space-y-3">
            <div>
              <label
                htmlFor="addon-install-bundle"
                className="mb-1 block text-xs font-medium text-[var(--hp-text)]"
              >
                Signed Bundle Path
              </label>
              <input
                id="addon-install-bundle"
                type="text"
                value={bundlePath}
                onChange={(e) => setBundlePath(e.target.value)}
                placeholder="/opt/hosting-panel/bundles/addon.tar.gz"
                className={`${INPUT_CLASS} font-mono`}
              />
            </div>

            <div>
              <label
                htmlFor="addon-install-key-id"
                className="mb-1 block text-xs font-medium text-[var(--hp-text)]"
              >
                Trusted Ed25519 Key ID
              </label>
              <input
                id="addon-install-key-id"
                type="text"
                value={keyId}
                onChange={(e) => setKeyId(e.target.value)}
                placeholder="release-ed25519-2026"
                className={`${INPUT_CLASS} font-mono`}
              />
            </div>

            <label className="flex cursor-pointer items-center gap-2.5 rounded-lg border border-[var(--hp-border)] bg-[var(--hp-elevated)] px-3 py-2 text-xs">
              <input
                type="checkbox"
                checked={enableImmediately}
                onChange={(e) => setEnableImmediately(e.target.checked)}
                className="h-4 w-4 rounded border-[var(--hp-border-strong)] accent-[var(--hp-accent)]"
              />
              <span className="text-[var(--hp-text)]">
                Enable addon immediately after signature verification &amp; schema migration
              </span>
            </label>
          </div>
        </div>

        {/* Copyable CLI Commands */}
        <div className="space-y-4">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-[var(--hp-text-secondary)]">
            <Terminal className="h-3.5 w-3.5" aria-hidden="true" />
            <span>CLI Install Steps</span>
          </div>

          <div className="space-y-3">
            <CopyField
              label="1. Verify Ed25519 Signature & SHA-256 Digest"
              value={verifyCommand}
              copyLabel="Verify command copied"
            />
            <CopyField
              label="2. Install Verified Addon Bundle"
              value={installCommand}
              copyLabel="Install command copied"
            />
          </div>
        </div>

        {/* Isolation & Verification Guarantees */}
        <div className="space-y-2.5 rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-4">
          <div className="flex items-center gap-2 text-xs font-semibold text-[var(--hp-text-strong)]">
            <KeyRound className="h-3.5 w-3.5 text-[var(--hp-text-secondary)]" aria-hidden="true" />
            <span>What the Control Plane Enforces</span>
          </div>
          <ul className="space-y-2 text-xs text-[var(--hp-text-secondary)]">
            <li className="flex items-start gap-2">
              <CheckCircle2
                className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-500"
                aria-hidden="true"
              />
              <span>
                Validates least-privilege capabilities (routes, hooks, events, workflows, agent ops,
                and UI slots).
              </span>
            </li>
            <li className="flex items-start gap-2">
              <CheckCircle2
                className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-500"
                aria-hidden="true"
              />
              <span>
                Runs database migrations strictly inside an isolated{' '}
                <code className="font-mono text-[var(--hp-text-strong)]">addon_&lt;slug&gt;</code>{' '}
                PostgreSQL schema.
              </span>
            </li>
            <li className="flex items-start gap-2">
              <CheckCircle2
                className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-500"
                aria-hidden="true"
              />
              <span>
                Enforces concurrency bulkheads, circuit-breaker fault isolation, and Linux cgroup v2
                resource ceilings.
              </span>
            </li>
          </ul>
        </div>
      </div>
    </Drawer>
  );
}
