import { useState } from 'react';
import { Check, Copy, Eye, EyeOff } from 'lucide-react';
import { useToast } from './Toast';

export interface CopyFieldProps {
  value: string;
  label?: string;
  masked?: boolean;
  className?: string;
  copyLabel?: string;
}

export function CopyField({
  value,
  label,
  masked = false,
  className = '',
  copyLabel = 'Copied to clipboard',
}: CopyFieldProps) {
  const [copied, setCopied] = useState(false);
  const [revealed, setRevealed] = useState(!masked);
  const toast = useToast();

  const handleCopy = async () => {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(value);
      }
      setCopied(true);
      toast.success(copyLabel);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      toast.error('Unable to copy to clipboard');
    }
  };

  return (
    <div className={`space-y-1 ${className}`.trim()}>
      {label && (
        <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
          {label}
        </div>
      )}
      <div className="flex items-center gap-1.5 rounded-lg border border-slate-700/80 bg-slate-950/90 px-2.5 py-1.5">
        <code className="hp-num min-w-0 flex-1 truncate font-mono text-xs text-slate-200">
          {revealed ? value : '••••••••••••••••••••••••'}
        </code>

        {masked && (
          <button
            type="button"
            onClick={() => setRevealed((r) => !r)}
            aria-label={revealed ? 'Hide value' : 'Reveal value'}
            className="rounded p-1 text-slate-400 transition-colors hover:bg-slate-800 hover:text-slate-100"
          >
            {revealed ? (
              <EyeOff className="h-3.5 w-3.5" aria-hidden="true" />
            ) : (
              <Eye className="h-3.5 w-3.5" aria-hidden="true" />
            )}
          </button>
        )}

        <button
          type="button"
          onClick={() => void handleCopy()}
          aria-label={copied ? 'Copied' : 'Copy value'}
          className="inline-flex items-center gap-1 rounded-md border border-slate-700/70 bg-slate-900 px-2 py-1 text-[11px] font-medium text-slate-300 transition-colors hover:border-slate-600 hover:bg-slate-800 hover:text-slate-100"
        >
          {copied ? (
            <>
              <Check className="h-3 w-3 text-emerald-400" aria-hidden="true" />
              <span className="text-emerald-300">Copied</span>
            </>
          ) : (
            <>
              <Copy className="h-3 w-3" aria-hidden="true" />
              <span>Copy</span>
            </>
          )}
        </button>
      </div>
    </div>
  );
}
