import { useEffect, useMemo, useRef, useState } from 'react';
import { Pause, Play, Radio, Search, Terminal, Trash2 } from 'lucide-react';
import { api } from '../../lib/api';
import type { LogChunk, LogSource } from '../../lib/types';
import { StatusBadge } from '../../components/StatusBadge';

export interface LiveLogViewerProps {
  appId: string;
  initialSource?: LogSource;
}

const LOG_SOURCES: ReadonlyArray<{ id: LogSource; label: string }> = [
  { id: 'build', label: 'Build' },
  { id: 'journald', label: 'journald' },
  { id: 'nginx_access', label: 'Nginx Access' },
  { id: 'nginx_error', label: 'Nginx Error' },
];

interface RenderedLogLine {
  id: number;
  timestamp: number;
  source: string;
  stream: string;
  line: string;
  unitName?: string;
}

type StreamState = 'connecting' | 'live' | 'error';

const MAX_LOG_LINES = 1000;

function parseLogEventData(raw: string, fallbackSource: LogSource): Omit<RenderedLogLine, 'id'> {
  try {
    const parsed = JSON.parse(raw) as Partial<LogChunk>;
    if (typeof parsed.line === 'string') {
      return {
        timestamp:
          typeof parsed.timestamp_unix_ms === 'number' ? parsed.timestamp_unix_ms : Date.now(),
        source: typeof parsed.source === 'string' && parsed.source ? parsed.source : fallbackSource,
        stream: typeof parsed.stream === 'string' && parsed.stream ? parsed.stream : 'stdout',
        line: parsed.line,
        unitName: typeof parsed.unit_name === 'string' ? parsed.unit_name : undefined,
      };
    }
  } catch {
    // Plain-text fallback
  }

  return {
    timestamp: Date.now(),
    source: fallbackSource,
    stream: 'stdout',
    line: raw,
  };
}

function formatLogTime(unixMs: number): string {
  const date = new Date(unixMs);
  if (Number.isNaN(date.getTime())) return '--:--:--';
  return date.toISOString().slice(11, 23);
}

export function LiveLogViewer({ appId, initialSource = 'journald' }: LiveLogViewerProps) {
  const [source, setSource] = useState<LogSource>(initialSource);
  const [lines, setLines] = useState<RenderedLogLine[]>([]);
  const [paused, setPaused] = useState(false);
  const [bufferedCount, setBufferedCount] = useState(0);
  const [searchTerm, setSearchTerm] = useState('');
  const [streamState, setStreamState] = useState<StreamState>('connecting');

  const pausedRef = useRef(paused);
  const bufferRef = useRef<RenderedLogLine[]>([]);
  const nextIdRef = useRef(1);

  useEffect(() => {
    pausedRef.current = paused;
  }, [paused]);

  useEffect(() => {
    if (!appId) return;

    setLines([]);
    setBufferedCount(0);
    bufferRef.current = [];
    setStreamState('connecting');

    if (typeof EventSource === 'undefined') {
      setStreamState('error');
      return;
    }

    const url = api.observability.buildLogStreamUrl(appId, {
      source,
      tail: 100,
      follow: true,
    });
    const es = new EventSource(url, { withCredentials: true });

    const handleChunk = (event: MessageEvent<string>) => {
      const parsed = parseLogEventData(String(event.data ?? ''), source);
      const entry: RenderedLogLine = {
        id: nextIdRef.current++,
        ...parsed,
      };

      if (pausedRef.current) {
        bufferRef.current = [...bufferRef.current.slice(-(MAX_LOG_LINES - 1)), entry];
        setBufferedCount(bufferRef.current.length);
        return;
      }

      setLines((prev) => [...prev.slice(-(MAX_LOG_LINES - 1)), entry]);
    };

    es.onopen = () => {
      setStreamState('live');
    };

    es.onmessage = (event) => {
      setStreamState('live');
      handleChunk(event);
    };

    es.addEventListener('log', (event) => {
      setStreamState('live');
      handleChunk(event as MessageEvent<string>);
    });

    es.onerror = () => {
      setStreamState('error');
    };

    return () => {
      es.close();
    };
  }, [appId, source]);

  const handleTogglePause = () => {
    if (paused) {
      const buffered = bufferRef.current;
      bufferRef.current = [];
      setBufferedCount(0);
      if (buffered.length > 0) {
        setLines((prev) => [...prev, ...buffered].slice(-MAX_LOG_LINES));
      }
      setPaused(false);
    } else {
      setPaused(true);
    }
  };

  const handleClear = () => {
    setLines([]);
    bufferRef.current = [];
    setBufferedCount(0);
  };

  const filteredLines = useMemo(() => {
    const query = searchTerm.trim().toLowerCase();
    if (!query) return lines;
    return lines.filter(
      (entry) =>
        entry.line.toLowerCase().includes(query) ||
        entry.stream.toLowerCase().includes(query) ||
        (entry.unitName?.toLowerCase().includes(query) ?? false),
    );
  }, [lines, searchTerm]);

  const badgeStatus = paused
    ? 'paused'
    : streamState === 'live'
      ? 'active'
      : streamState === 'connecting'
        ? 'running'
        : 'degraded';

  const badgeLabel = paused
    ? bufferedCount > 0
      ? `Paused (+${bufferedCount})`
      : 'Paused'
    : streamState === 'live'
      ? 'Live SSE'
      : streamState === 'connecting'
        ? 'Connecting'
        : 'Reconnecting';

  return (
    <section
      aria-label="Live Log Viewer"
      className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-5"
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <Terminal className="h-4 w-4 text-sky-400" aria-hidden="true" />
          <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
            Unified Live Logs
          </h3>
          <StatusBadge status={badgeStatus} label={badgeLabel} />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleTogglePause}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:border-slate-600 hover:bg-slate-800"
          >
            {paused ? (
              <>
                <Play className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
                Resume
              </>
            ) : (
              <>
                <Pause className="h-3.5 w-3.5 text-amber-400" aria-hidden="true" />
                Pause
              </>
            )}
          </button>

          <button
            type="button"
            onClick={handleClear}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-300 transition-colors hover:border-slate-600 hover:bg-slate-800"
          >
            <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
            Clear
          </button>
        </div>
      </div>

      {/* Source switcher & search filter */}
      <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
        <div role="tablist" aria-label="Log source" className="flex flex-wrap items-center gap-1.5">
          {LOG_SOURCES.map((tab) => {
            const active = source === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => setSource(tab.id)}
                className={`rounded-lg px-3 py-1.5 text-xs font-medium transition-colors ${
                  active
                    ? 'bg-sky-500/20 text-sky-300 ring-1 ring-inset ring-sky-500/40'
                    : 'border border-slate-800 bg-slate-950/60 text-slate-400 hover:bg-slate-800/70 hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            );
          })}
        </div>

        <div className="relative min-w-[220px] flex-1 sm:max-w-xs">
          <Search
            className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500"
            aria-hidden="true"
          />
          <input
            type="search"
            aria-label="Filter logs"
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            placeholder="Filter log lines…"
            className="w-full rounded-lg border border-slate-700 bg-slate-950 py-1.5 pl-8 pr-3 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
          />
        </div>
      </div>

      {/* Log output terminal */}
      <div
        role="log"
        aria-live="polite"
        className="mt-4 h-72 overflow-y-auto rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-xs leading-relaxed text-slate-200"
      >
        {filteredLines.length === 0 ? (
          <div className="flex h-full flex-col items-center justify-center gap-2 text-slate-500">
            <Radio className="h-4 w-4 text-slate-600" aria-hidden="true" />
            <span>
              {lines.length === 0
                ? `Waiting for ${LOG_SOURCES.find((s) => s.id === source)?.label ?? source} log chunks…`
                : 'No log lines match the current filter.'}
            </span>
          </div>
        ) : (
          <div className="space-y-1">
            {filteredLines.map((entry) => (
              <div
                key={entry.id}
                className="flex items-start gap-2.5 rounded px-1.5 py-0.5 hover:bg-slate-900/90"
              >
                <span className="shrink-0 text-slate-500">{formatLogTime(entry.timestamp)}</span>
                <span
                  className={`shrink-0 rounded px-1 text-[10px] uppercase ${
                    entry.stream === 'stderr'
                      ? 'bg-rose-500/20 text-rose-300'
                      : 'bg-slate-800 text-slate-400'
                  }`}
                >
                  {entry.stream}
                </span>
                <span className="min-w-0 break-all whitespace-pre-wrap text-slate-100">
                  {entry.line}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="mt-2 flex items-center justify-between font-mono text-[11px] text-slate-500">
        <span>
          Showing {filteredLines.length} of {lines.length} lines
        </span>
        <span>Source: {source}</span>
      </div>
    </section>
  );
}
