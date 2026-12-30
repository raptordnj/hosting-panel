import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

// ============================================================================
// Deterministic Mocks for xterm.js, FitAddon, CSS, WebSocket & ResizeObserver
// ============================================================================

interface MockTerminalInstance {
  cols: number;
  rows: number;
  writes: string[];
  cleared: number;
  focused: number;
  disposed: boolean;
  openedEl: HTMLElement | null;
  addons: unknown[];
  emitData: (data: string) => void;
  emitResize: (size: { cols: number; rows: number }) => void;
}

const mockTerminals: MockTerminalInstance[] = [];
const mockFitAddons: Array<{ fitCalls: number; disposed: boolean }> = [];

vi.mock('@xterm/xterm/css/xterm.css', () => ({}));

vi.mock('@xterm/xterm', () => {
  class FakeTerminal {
    cols = 100;
    rows = 30;
    writes: string[] = [];
    cleared = 0;
    focused = 0;
    disposed = false;
    openedEl: HTMLElement | null = null;
    addons: unknown[] = [];

    private dataListeners: Array<(data: string) => void> = [];
    private resizeListeners: Array<(size: { cols: number; rows: number }) => void> = [];

    constructor() {
      mockTerminals.push(this);
    }

    loadAddon(addon: unknown) {
      this.addons.push(addon);
    }

    open(el: HTMLElement) {
      this.openedEl = el;
    }

    write(data: string) {
      this.writes.push(data);
    }

    clear() {
      this.cleared += 1;
    }

    focus() {
      this.focused += 1;
    }

    onData(cb: (data: string) => void) {
      this.dataListeners.push(cb);
      return {
        dispose: () => {
          this.dataListeners = this.dataListeners.filter((fn) => fn !== cb);
        },
      };
    }

    onResize(cb: (size: { cols: number; rows: number }) => void) {
      this.resizeListeners.push(cb);
      return {
        dispose: () => {
          this.resizeListeners = this.resizeListeners.filter((fn) => fn !== cb);
        },
      };
    }

    dispose() {
      this.disposed = true;
    }

    emitData(data: string) {
      for (const cb of this.dataListeners) cb(data);
    }

    emitResize(size: { cols: number; rows: number }) {
      this.cols = size.cols;
      this.rows = size.rows;
      for (const cb of this.resizeListeners) cb(size);
    }
  }

  return { Terminal: FakeTerminal };
});

vi.mock('@xterm/addon-fit', () => {
  class FakeFitAddon {
    fitCalls = 0;
    disposed = false;

    constructor() {
      mockFitAddons.push(this);
    }

    fit() {
      this.fitCalls += 1;
    }

    dispose() {
      this.disposed = true;
    }
  }

  return { FitAddon: FakeFitAddon };
});

class MockWebSocket {
  static readonly CONNECTING = 0;
  static readonly OPEN = 1;
  static readonly CLOSING = 2;
  static readonly CLOSED = 3;

  static instances: MockWebSocket[] = [];

  readonly url: string;
  readyState: number = MockWebSocket.CONNECTING;
  sent: string[] = [];
  closeCalls: Array<{ code?: number; reason?: string }> = [];

  onopen: ((ev: Event) => void) | null = null;
  onmessage: ((ev: MessageEvent) => void) | null = null;
  onerror: ((ev: Event) => void) | null = null;
  onclose: ((ev: CloseEvent) => void) | null = null;

  constructor(url: string) {
    this.url = url;
    MockWebSocket.instances.push(this);
  }

  send(data: string) {
    this.sent.push(data);
  }

  close(code?: number, reason?: string) {
    this.closeCalls.push({ code, reason });
    this.readyState = MockWebSocket.CLOSED;
  }

  triggerOpen() {
    this.readyState = MockWebSocket.OPEN;
    this.onopen?.(new Event('open'));
  }

  triggerMessage(payload: unknown) {
    const data = typeof payload === 'string' ? payload : JSON.stringify(payload);
    this.onmessage?.(new MessageEvent('message', { data }));
  }

  triggerError() {
    this.onerror?.(new Event('error'));
  }

  triggerClose(code = 1006, reason = 'abnormal closure') {
    this.readyState = MockWebSocket.CLOSED;
    this.onclose?.({ code, reason } as CloseEvent);
  }
}

const mockResizeObservers: Array<{ observed: Element[]; disconnected: boolean }> = [];

class MockResizeObserver {
  observed: Element[] = [];
  disconnected = false;

  constructor(_cb: ResizeObserverCallback) {
    mockResizeObservers.push(this);
  }

  observe(el: Element) {
    this.observed.push(el);
  }

  unobserve() {
    // noop
  }

  disconnect() {
    this.disconnected = true;
  }
}

import { WebTerminalPane } from '../WebTerminalPane';
import { getTerminalWebSocketURL } from '../accessApi';

describe('WebTerminalPane', () => {
  beforeEach(() => {
    mockTerminals.length = 0;
    mockFitAddons.length = 0;
    MockWebSocket.instances.length = 0;
    mockResizeObservers.length = 0;
    vi.stubGlobal('WebSocket', MockWebSocket);
    vi.stubGlobal('ResizeObserver', MockResizeObserver);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('builds credential-free WS URL, streams input/resize JSON frames, renders output/exit banners, and cleans up on unmount', async () => {
    const user = userEvent.setup();

    const { unmount } = render(
      <WebTerminalPane
        appId="app-prod-42"
        appName="Billing API"
        username="deploy_user"
        workingDir="/srv/apps/app-prod-42/current"
      />,
    );

    expect(screen.getByText('Billing API — Web Terminal')).toBeInTheDocument();
    expect(screen.getByText('Isolated UID: deploy_user')).toBeInTheDocument();
    expect(screen.getByText('Connecting')).toBeInTheDocument();

    // Wait for lazy xterm + WebSocket creation
    await waitFor(() => {
      expect(MockWebSocket.instances).toHaveLength(1);
    });

    const ws = MockWebSocket.instances[0]!;
    const term = mockTerminals[0]!;
    const fitAddon = mockFitAddons[0]!;

    // Verify WS URL structure and absence of any credentials/tokens in query string
    const parsedUrl = new URL(ws.url);
    expect(parsedUrl.protocol).toMatch(/^ws:/);
    expect(parsedUrl.pathname).toBe('/api/v1/apps/app-prod-42/terminal/ws');
    expect(parsedUrl.searchParams.get('username')).toBe('deploy_user');
    expect(parsedUrl.searchParams.get('working_dir')).toBe('/srv/apps/app-prod-42/current');
    expect(parsedUrl.searchParams.get('cols')).toBe('100');
    expect(parsedUrl.searchParams.get('rows')).toBe('30');
    expect(parsedUrl.search).not.toMatch(/token|csrf|password|secret|auth/i);

    // Open connection -> status becomes Connected and initial resize frame is sent
    act(() => {
      ws.triggerOpen();
    });

    expect(screen.getByText('Connected')).toBeInTheDocument();
    expect(screen.getByText('100×30')).toBeInTheDocument();
    expect(ws.sent.map((s) => JSON.parse(s))).toEqual([
      { type: 'resize', cols: 100, rows: 30 },
    ]);

    // Typing input into xterm emits JSON input frame
    act(() => {
      term.emitData('ls -la\r');
    });
    expect(JSON.parse(ws.sent[1]!)).toEqual({ type: 'input', data: 'ls -la\r' });

    // Resizing xterm emits JSON resize frame (and deduplicates identical dimensions)
    act(() => {
      term.emitResize({ cols: 120, rows: 40 });
      term.emitResize({ cols: 120, rows: 40 });
    });
    expect(ws.sent).toHaveLength(3);
    expect(JSON.parse(ws.sent[2]!)).toEqual({ type: 'resize', cols: 120, rows: 40 });
    expect(screen.getByText('120×40')).toBeInTheDocument();

    // Server output frame writes directly into xterm
    act(() => {
      ws.triggerMessage({ type: 'output', data: 'total 12\r\nindex.ts\r\n' });
    });
    expect(term.writes).toContain('total 12\r\nindex.ts\r\n');

    // Clear and Expand buttons work
    await user.click(screen.getByRole('button', { name: /^clear$/i }));
    expect(term.cleared).toBe(1);

    await user.click(screen.getByRole('button', { name: /expand terminal height/i }));
    expect(screen.getByRole('button', { name: /collapse terminal height/i })).toBeInTheDocument();

    // Server exit frame updates state to Disconnected and renders exit banner
    act(() => {
      ws.triggerMessage({ type: 'exit', code: 130 });
    });
    expect(screen.getByText('Disconnected')).toBeInTheDocument();
    expect(screen.getByRole('status')).toHaveTextContent('Shell session exited with code 130.');
    expect(term.writes.some((w) => w.includes('Process exited with code 130'))).toBe(true);

    // Start New Session reconnects with a fresh WebSocket
    await user.click(screen.getByRole('button', { name: /start new session/i }));
    await waitFor(() => {
      expect(MockWebSocket.instances).toHaveLength(2);
    });
    const ws2 = MockWebSocket.instances[1]!;
    act(() => {
      ws2.triggerOpen();
    });
    expect(screen.getByText('Connected')).toBeInTheDocument();

    // Unmount sends close JSON frame, closes WS with code 1000, disconnects observer, disposes xterm
    unmount();

    expect(ws2.sent.map((s) => JSON.parse(s))).toContainEqual({ type: 'close' });
    expect(ws2.closeCalls).toContainEqual({ code: 1000, reason: 'terminal unmounted' });
    expect(fitAddon.disposed).toBe(true);
    expect(mockTerminals[1]!.disposed).toBe(true);
    expect(mockResizeObservers.every((obs) => obs.disconnected)).toBe(true);
  });

  it('displays server error frames and abnormal disconnect banners', async () => {
    render(<WebTerminalPane appId="app-err" />);

    await waitFor(() => {
      expect(MockWebSocket.instances).toHaveLength(1);
    });
    const ws = MockWebSocket.instances[0]!;
    const term = mockTerminals[0]!;

    act(() => {
      ws.triggerOpen();
      ws.triggerMessage({ type: 'error', error: 'PTY allocation denied' });
    });

    expect(screen.getByRole('status')).toHaveTextContent('PTY allocation denied');
    expect(term.writes.some((w) => w.includes('PTY allocation denied'))).toBe(true);

    act(() => {
      ws.triggerClose(1006, 'upstream lost');
    });

    expect(screen.getByText('Disconnected')).toBeInTheDocument();
    expect(term.writes.some((w) => w.includes('Disconnected (code 1006 — upstream lost)'))).toBe(
      true,
    );
  });

  it('constructs wss:// URL cleanly without credentials when encoding special app IDs', () => {
    const url = getTerminalWebSocketURL('app/special', {
      username: 'ops',
      cols: 132,
      rows: 43,
    });
    expect(url).toContain('/api/v1/apps/app%2Fspecial/terminal/ws');
    expect(url).toContain('username=ops');
    expect(url).toContain('cols=132');
    expect(url).toContain('rows=43');
    expect(url).not.toMatch(/token|password|secret|csrf/i);
  });
});
