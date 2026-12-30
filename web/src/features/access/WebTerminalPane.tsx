import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { Terminal as XTermTerminal } from '@xterm/xterm';
import type { FitAddon as XTermFitAddon } from '@xterm/addon-fit';
import {
  AlertTriangle,
  Eraser,
  Maximize2,
  Minimize2,
  RefreshCw,
  ShieldCheck,
  Terminal as TerminalIcon,
} from 'lucide-react';
import { StatusBadge } from '../../components/StatusBadge';
import { Button } from '../../components/ui';
import {
  getTerminalWebSocketURL,
  type TerminalClientFrame,
  type TerminalServerFrame,
} from './accessApi';

export interface WebTerminalPaneProps {
  appId: string;
  appName?: string;
  username?: string;
  workingDir?: string;
}

type ConnectionState = 'connecting' | 'connected' | 'disconnected';

const DEFAULT_COLS = 80;
const DEFAULT_ROWS = 24;
const MAX_DIM = 1000;

function clampDim(value: number | undefined, fallback: number): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 1) {
    return fallback;
  }
  return Math.min(Math.floor(value), MAX_DIM);
}

function deriveIsolatedUidLabel(appId: string, username?: string): string {
  if (username && username.trim() !== '') {
    return username.trim();
  }
  const clean = appId.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 12) || 'site';
  return `app_${clean}`;
}

export function WebTerminalPane({
  appId,
  appName,
  username,
  workingDir,
}: WebTerminalPaneProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const terminalRef = useRef<XTermTerminal | null>(null);
  const fitAddonRef = useRef<XTermFitAddon | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const lastSentSizeRef = useRef<{ cols: number; rows: number } | null>(null);

  const [connectionState, setConnectionState] = useState<ConnectionState>('connecting');
  const [exitCode, setExitCode] = useState<number | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [dimensions, setDimensions] = useState<{ cols: number; rows: number }>({
    cols: DEFAULT_COLS,
    rows: DEFAULT_ROWS,
  });
  const [expanded, setExpanded] = useState(false);
  const [reconnectSeq, setReconnectSeq] = useState(0);

  const isolatedUidLabel = useMemo(
    () => deriveIsolatedUidLabel(appId, username),
    [appId, username],
  );

  const sendFrame = useCallback((ws: WebSocket | null, frame: TerminalClientFrame) => {
    if (!ws || ws.readyState !== WebSocket.OPEN) return;
    try {
      ws.send(JSON.stringify(frame));
    } catch {
      // Socket closed concurrently; onclose handles state update.
    }
  }, []);

  const sendResizeIfChanged = useCallback(
    (ws: WebSocket | null, cols: number, rows: number, force = false) => {
      const safeCols = clampDim(cols, DEFAULT_COLS);
      const safeRows = clampDim(rows, DEFAULT_ROWS);
      setDimensions((prev) =>
        prev.cols === safeCols && prev.rows === safeRows
          ? prev
          : { cols: safeCols, rows: safeRows },
      );
      if (!ws || ws.readyState !== WebSocket.OPEN) return;
      const last = lastSentSizeRef.current;
      if (!force && last && last.cols === safeCols && last.rows === safeRows) {
        return;
      }
      lastSentSizeRef.current = { cols: safeCols, rows: safeRows };
      sendFrame(ws, { type: 'resize', cols: safeCols, rows: safeRows });
    },
    [sendFrame],
  );

  const syncTerminalSize = useCallback(() => {
    const term = terminalRef.current;
    const fitAddon = fitAddonRef.current;
    if (!term || !fitAddon) return;

    try {
      fitAddon.fit();
    } catch {
      // Layout measurements may be unavailable in headless/jsdom environments.
    }

    sendResizeIfChanged(wsRef.current, term.cols, term.rows, false);
  }, [sendResizeIfChanged]);

  useEffect(() => {
    let disposed = false;
    let resizeRaf: number | null = null;
    let resizeObserver: ResizeObserver | null = null;
    let dataDisposable: { dispose: () => void } | null = null;
    let resizeDisposable: { dispose: () => void } | null = null;
    let term: XTermTerminal | null = null;
    let fitAddon: XTermFitAddon | null = null;
    let ws: WebSocket | null = null;

    setConnectionState('connecting');
    setExitCode(null);
    setErrorMessage(null);
    lastSentSizeRef.current = null;

    const scheduleFit = () => {
      if (disposed) return;
      if (typeof window !== 'undefined' && typeof window.requestAnimationFrame === 'function') {
        if (resizeRaf !== null) {
          window.cancelAnimationFrame(resizeRaf);
        }
        resizeRaf = window.requestAnimationFrame(() => {
          resizeRaf = null;
          if (!disposed) {
            syncTerminalSize();
          }
        });
      } else {
        syncTerminalSize();
      }
    };

    const handleWindowResize = () => {
      scheduleFit();
    };

    const mountTerminal = async () => {
      try {
        // Lazy-load xterm + CSS + FitAddon dynamically so main bundle pays 0 bytes.
        const [xtermMod, fitMod] = await Promise.all([
          import('@xterm/xterm'),
          import('@xterm/addon-fit'),
          import('@xterm/xterm/css/xterm.css'),
        ]);

        if (disposed) return;

        const containerEl = containerRef.current;
        if (!containerEl) return;

        const TerminalCtor = xtermMod.Terminal;
        const FitAddonCtor = fitMod.FitAddon;

        term = new TerminalCtor({
          cursorBlink: true,
          convertEol: false,
          scrollback: 5000,
          fontSize: 13,
          lineHeight: 1.35,
          fontFamily:
            '"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
          theme: {
            background: '#0b1120',
            foreground: '#e2e8f0',
            cursor: '#38bdf8',
            cursorAccent: '#0b1120',
            selectionBackground: 'rgba(56, 189, 248, 0.28)',
            black: '#1e293b',
            red: '#fb7185',
            green: '#34d399',
            yellow: '#fbbf24',
            blue: '#38bdf8',
            magenta: '#c084fc',
            cyan: '#22d3ee',
            white: '#e2e8f0',
            brightBlack: '#64748b',
            brightRed: '#fda4af',
            brightGreen: '#6ee7b7',
            brightYellow: '#fcd34d',
            brightBlue: '#7dd3fc',
            brightMagenta: '#d8b4fe',
            brightCyan: '#67e8f9',
            brightWhite: '#f8fafc',
          },
        });

        fitAddon = new FitAddonCtor();
        term.loadAddon(fitAddon);

        terminalRef.current = term;
        fitAddonRef.current = fitAddon;

        try {
          term.open(containerEl);
        } catch {
          // Headless/jsdom DOM implementations may lack full canvas metrics; continue safely.
        }

        try {
          fitAddon.fit();
        } catch {
          // Ignore fit errors when element has zero layout dimensions.
        }

        const initialCols = clampDim(term.cols, DEFAULT_COLS);
        const initialRows = clampDim(term.rows, DEFAULT_ROWS);
        setDimensions({ cols: initialCols, rows: initialRows });

        if (typeof WebSocket === 'undefined') {
          setConnectionState('disconnected');
          setErrorMessage('WebSocket is unavailable in this browser environment.');
          return;
        }

        const wsUrl = getTerminalWebSocketURL(appId, {
          username,
          working_dir: workingDir,
          cols: initialCols,
          rows: initialRows,
        });

        ws = new WebSocket(wsUrl);
        wsRef.current = ws;

        let exitedCleanly = false;

        dataDisposable = term.onData((data) => {
          sendFrame(ws, { type: 'input', data });
        });

        resizeDisposable = term.onResize(({ cols, rows }) => {
          sendResizeIfChanged(ws, cols, rows, false);
        });

        ws.onopen = () => {
          if (disposed) {
            ws?.close(1000, 'component unmounted');
            return;
          }
          setConnectionState('connected');
          setErrorMessage(null);
          setExitCode(null);
          lastSentSizeRef.current = null;

          try {
            fitAddon?.fit();
          } catch {
            // Safe fallback when layout box is unavailable.
          }

          sendResizeIfChanged(
            ws,
            clampDim(term?.cols, initialCols),
            clampDim(term?.rows, initialRows),
            true,
          );

          try {
            term?.focus();
          } catch {
            // Ignore focus error in non-interactive test environments.
          }
        };

        ws.onmessage = (event: MessageEvent) => {
          if (disposed || !term) return;
          const raw = typeof event.data === 'string' ? event.data : '';
          if (!raw) return;

          try {
            const msg = JSON.parse(raw) as TerminalServerFrame;
            switch (msg.type) {
              case 'output':
                if (typeof msg.data === 'string' && msg.data.length > 0) {
                  term.write(msg.data);
                }
                break;
              case 'exit': {
                exitedCleanly = true;
                const code = typeof msg.code === 'number' ? msg.code : 0;
                setExitCode(code);
                setConnectionState('disconnected');
                term.write(`\r\n\x1b[33m[Process exited with code ${code}]\x1b[0m\r\n`);
                break;
              }
              case 'error': {
                const detail = msg.error || 'Terminal stream error';
                setErrorMessage(detail);
                term.write(`\r\n\x1b[31m[Terminal error: ${detail}]\x1b[0m\r\n`);
                break;
              }
              case 'pong':
                break;
              default:
                break;
            }
          } catch {
            term.write(raw);
          }
        };

        ws.onerror = () => {
          if (disposed) return;
          setErrorMessage((prev) => prev ?? 'WebSocket connection error.');
        };

        ws.onclose = (event: CloseEvent) => {
          if (disposed) return;
          setConnectionState('disconnected');
          if (!exitedCleanly && event.code !== 1000) {
            const reason = event.reason ? ` — ${event.reason}` : '';
            term?.write(
              `\r\n\x1b[90m[Disconnected (code ${event.code}${reason})]\x1b[0m\r\n`,
            );
          }
        };

        if (typeof window !== 'undefined') {
          window.addEventListener('resize', handleWindowResize);
        }
        if (typeof ResizeObserver !== 'undefined') {
          resizeObserver = new ResizeObserver(() => {
            scheduleFit();
          });
          resizeObserver.observe(containerEl);
        }
      } catch (err) {
        if (!disposed) {
          setConnectionState('disconnected');
          setErrorMessage(
            err instanceof Error ? err.message : 'Unable to initialize terminal session.',
          );
        }
      }
    };

    void mountTerminal();

    return () => {
      disposed = true;

      if (resizeRaf !== null && typeof window !== 'undefined') {
        window.cancelAnimationFrame(resizeRaf);
        resizeRaf = null;
      }
      if (typeof window !== 'undefined') {
        window.removeEventListener('resize', handleWindowResize);
      }
      if (resizeObserver) {
        resizeObserver.disconnect();
        resizeObserver = null;
      }

      if (ws) {
        ws.onopen = null;
        ws.onmessage = null;
        ws.onerror = null;
        ws.onclose = null;
        if (ws.readyState === WebSocket.OPEN) {
          sendFrame(ws, { type: 'close' });
        }
        if (
          ws.readyState === WebSocket.OPEN ||
          ws.readyState === WebSocket.CONNECTING
        ) {
          try {
            ws.close(1000, 'terminal unmounted');
          } catch {
            // Ignore close errors on teardown.
          }
        }
      }
      wsRef.current = null;

      try {
        dataDisposable?.dispose();
      } catch {
        // Ignore disposable cleanup errors.
      }
      try {
        resizeDisposable?.dispose();
      } catch {
        // Ignore disposable cleanup errors.
      }
      try {
        fitAddon?.dispose();
      } catch {
        // Ignore addon cleanup errors.
      }
      try {
        term?.dispose();
      } catch {
        // Ignore xterm disposal errors.
      }

      terminalRef.current = null;
      fitAddonRef.current = null;
      lastSentSizeRef.current = null;
    };
  }, [appId, username, workingDir, reconnectSeq, sendFrame, sendResizeIfChanged, syncTerminalSize]);

  // Refit xterm cleanly whenever height expansion changes.
  useEffect(() => {
    const timer = setTimeout(() => {
      syncTerminalSize();
    }, 30);
    return () => clearTimeout(timer);
  }, [expanded, syncTerminalSize]);

  const handleReconnect = () => {
    setReconnectSeq((prev) => prev + 1);
  };

  const handleClear = () => {
    try {
      terminalRef.current?.clear();
      terminalRef.current?.focus();
    } catch {
      // Safe no-op in headless/jsdom environments.
    }
  };

  const statusMeta: { status: string; label: string } =
    connectionState === 'connected'
      ? { status: 'active', label: 'Connected' }
      : connectionState === 'connecting'
        ? { status: 'activating', label: 'Connecting' }
        : { status: 'stopped', label: 'Disconnected' };

  return (
    <section
      aria-label="Interactive Web Terminal"
      className="hp-terminal overflow-hidden rounded-2xl border border-slate-800/90 shadow-lg"
    >
      {/* Terminal Chrome Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/90 bg-slate-950/90 px-4 py-2.5">
        <div className="flex flex-wrap items-center gap-2.5">
          <div className="flex items-center gap-2">
            <span className="flex h-6 w-6 items-center justify-center rounded-lg border border-sky-500/30 bg-sky-500/10 text-sky-300">
              <TerminalIcon className="h-3.5 w-3.5" aria-hidden="true" />
            </span>
            <span className="text-xs font-semibold tracking-tight text-slate-100">
              {appName ? `${appName} — Web Terminal` : 'Web Terminal'}
            </span>
          </div>

          <StatusBadge status={statusMeta.status} label={statusMeta.label} />

          <span
            title="Confined Linux user identity (UID/GID isolation)"
            className="inline-flex items-center gap-1.5 rounded-full border border-indigo-500/30 bg-indigo-500/10 px-2.5 py-0.5 font-mono text-[11px] font-medium text-indigo-300"
          >
            <ShieldCheck className="h-3 w-3 shrink-0" aria-hidden="true" />
            <span>Isolated UID: {isolatedUidLabel}</span>
          </span>

          <span className="hp-num hidden rounded-md border border-slate-800 bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-slate-400 sm:inline-block">
            {dimensions.cols}×{dimensions.rows}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <Button
            size="xs"
            variant="secondary"
            onClick={handleReconnect}
            leftIcon={<RefreshCw className="h-3 w-3" aria-hidden="true" />}
          >
            Reconnect
          </Button>
          <Button
            size="xs"
            variant="secondary"
            onClick={handleClear}
            leftIcon={<Eraser className="h-3 w-3" aria-hidden="true" />}
          >
            Clear
          </Button>
          <Button
            size="xs"
            variant="secondary"
            onClick={() => setExpanded((prev) => !prev)}
            aria-label={expanded ? 'Collapse terminal height' : 'Expand terminal height'}
            leftIcon={
              expanded ? (
                <Minimize2 className="h-3 w-3" aria-hidden="true" />
              ) : (
                <Maximize2 className="h-3 w-3" aria-hidden="true" />
              )
            }
          >
            {expanded ? 'Collapse' : 'Expand'}
          </Button>
        </div>
      </div>

      {/* Inline Exit / Error Status Strip */}
      {(errorMessage || exitCode !== null) && (
        <div
          role="status"
          className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 bg-slate-900/90 px-4 py-2 text-xs"
        >
          <div className="flex items-center gap-2">
            <AlertTriangle
              className={`h-3.5 w-3.5 shrink-0 ${errorMessage ? 'text-rose-400' : 'text-amber-400'}`}
              aria-hidden="true"
            />
            <span className={errorMessage ? 'text-rose-200' : 'text-amber-200'}>
              {errorMessage
                ? errorMessage
                : `Shell session exited with code ${exitCode}.`}
            </span>
          </div>
          <Button size="xs" variant="outline" onClick={handleReconnect}>
            Start New Session
          </Button>
        </div>
      )}

      {/* Lazy-Loaded xterm.js Viewport */}
      <div
        ref={containerRef}
        data-testid="web-terminal-viewport"
        className={`w-full overflow-hidden bg-[#0b1120] p-2.5 transition-[height] duration-150 ${
          expanded ? 'h-[70vh] min-h-[540px]' : 'h-[400px]'
        }`}
      />

      {/* Footer Security Metadata Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-800/90 bg-slate-950/90 px-4 py-1.5 font-mono text-[11px] text-slate-400">
        <span>Same-Origin RFC 6455 PTY · Confined to /srv/apps/{appId}</span>
        <span>Idle timeout 15m · Full audit logging active</span>
      </div>
    </section>
  );
}

export default WebTerminalPane;
