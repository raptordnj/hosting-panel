import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClientProvider } from '@tanstack/react-query';
import { ToastProvider } from '../../../components/ui';
import { clearCsrfToken, setCsrfToken } from '../../../lib/api';
import { createQueryClient } from '../../../lib/queryClient';
import {
  getTerminalWebSocketURL,
  type AccessAccount,
  type ActiveSession,
  type SSHKey,
} from '../accessApi';
import { AccessManagerView } from '../AccessManagerView';
import { WebTerminalPane } from '../WebTerminalPane';

// ============================================================================
// Mock Lazy-Loaded @xterm/xterm & @xterm/addon-fit for deterministic jsdom tests
// ============================================================================

interface MockXTermInstance {
  cols: number;
  rows: number;
  open: ReturnType<typeof vi.fn>;
  loadAddon: ReturnType<typeof vi.fn>;
  write: ReturnType<typeof vi.fn>;
  clear: ReturnType<typeof vi.fn>;
  focus: ReturnType<typeof vi.fn>;
  dispose: ReturnType<typeof vi.fn>;
  onData: ReturnType<typeof vi.fn>;
  onResize: ReturnType<typeof vi.fn>;
  emitData: (data: string) => void;
  emitResize: (dims: { cols: number; rows: number }) => void;
}

const xtermInstances: MockXTermInstance[] = [];
const fitAddonInstances: Array<{ fit: ReturnType<typeof vi.fn>; dispose: ReturnType<typeof vi.fn> }> = [];

vi.mock('@xterm/xterm', () => {
  class MockTerminal {
    cols = 80;
    rows = 24;
    private dataListeners: Array<(data: string) => void> = [];
    private resizeListeners: Array<(dims: { cols: number; rows: number }) => void> = [];

    open = vi.fn();
    loadAddon = vi.fn();
    write = vi.fn();
    clear = vi.fn();
    focus = vi.fn();
    dispose = vi.fn();

    onData = vi.fn((cb: (data: string) => void) => {
      this.dataListeners.push(cb);
      return { dispose: vi.fn() };
    });

    onResize = vi.fn((cb: (dims: { cols: number; rows: number }) => void) => {
      this.resizeListeners.push(cb);
      return { dispose: vi.fn() };
    });

    emitData = (data: string) => {
      for (const cb of this.dataListeners) cb(data);
    };

    emitResize = (dims: { cols: number; rows: number }) => {
      this.cols = dims.cols;
      this.rows = dims.rows;
      for (const cb of this.resizeListeners) cb(dims);
    };

    constructor() {
      xtermInstances.push(this);
    }
  }
  return { Terminal: MockTerminal };
});

vi.mock('@xterm/addon-fit', () => {
  class MockFitAddon {
    fit = vi.fn();
    dispose = vi.fn();
    constructor() {
      fitAddonInstances.push(this);
    }
  }
  return { FitAddon: MockFitAddon };
});

vi.mock('@xterm/xterm/css/xterm.css', () => ({}));

// ============================================================================
// Mock WebSocket for RFC 6455 terminal tests
// ============================================================================

class MockWebSocket {
  static readonly CONNECTING = 0;
  static readonly OPEN = 1;
  static readonly CLOSING = 2;
  static readonly CLOSED = 3;

  static instances: MockWebSocket[] = [];

  readonly CONNECTING = 0;
  readonly OPEN = 1;
  readonly CLOSING = 2;
  readonly CLOSED = 3;

  url: string;
  readyState: number = MockWebSocket.CONNECTING;
  sent: string[] = [];

  onopen: ((ev: Event) => void) | null = null;
  onmessage: ((ev: MessageEvent) => void) | null = null;
  onerror: ((ev: Event) => void) | null = null;
  onclose: ((ev: CloseEvent) => void) | null = null;

  send = vi.fn((data: string) => {
    this.sent.push(data);
  });

  close = vi.fn((code = 1000, reason = '') => {
    this.readyState = MockWebSocket.CLOSED;
    this.onclose?.({ code, reason } as CloseEvent);
  });

  constructor(url: string) {
    this.url = url;
    MockWebSocket.instances.push(this);
  }

  simulateOpen() {
    this.readyState = MockWebSocket.OPEN;
    this.onopen?.(new Event('open'));
  }

  simulateServerMessage(payload: unknown) {
    const data = typeof payload === 'string' ? payload : JSON.stringify(payload);
    this.onmessage?.({ data } as MessageEvent);
  }

  simulateClose(code = 1000, reason = '') {
    this.readyState = MockWebSocket.CLOSED;
    this.onclose?.({ code, reason } as CloseEvent);
  }
}

// ============================================================================
// Test Fixtures & Helpers
// ============================================================================

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function xmlResponse(xml: string, filename: string): Response {
  return new Response(xml, {
    status: 200,
    headers: {
      'Content-Type': 'application/xml; charset=utf-8',
      'Content-Disposition': `attachment; filename="${filename}"`,
    },
  });
}

function makeFixtures() {
  const accounts: AccessAccount[] = [
    {
      id: 'acc_01',
      app_id: 'app-123',
      username: 'deploy_sftp',
      protocol: 'sftp',
      home_subpath: 'shared/releases',
      read_only: false,
      has_password: true,
      ip_allowlist: ['203.0.113.10/32', '10.0.0.0/8'],
      quota_mb: 512,
      status: 'active',
      created_at: '2026-12-30T08:00:00Z',
      updated_at: '2026-12-30T08:00:00Z',
    },
    {
      id: 'acc_02',
      app_id: 'app-123',
      username: 'readonly_ftp',
      protocol: 'ftps',
      home_subpath: '',
      read_only: true,
      has_password: true,
      ip_allowlist: [],
      quota_mb: 0,
      status: 'active',
      created_at: '2026-12-30T08:15:00Z',
      updated_at: '2026-12-30T08:15:00Z',
    },
  ];

  const sshKeys: SSHKey[] = [
    {
      id: 'sshk_01',
      account_id: 'acc_01',
      app_id: 'app-123',
      label: 'Release Bot Ed25519',
      public_key: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyDataForTesting1234567890 bot@ci',
      fingerprint_sha256: 'SHA256:abcDEF1234567890fingerprintXYZ',
      key_type: 'ssh-ed25519',
      created_at: '2026-12-30T08:05:00Z',
    },
  ];

  const sessions: ActiveSession[] = [
    {
      session_id: 'sess-4218',
      username: 'deploy_sftp',
      protocol: 'sftp',
      remote_ip: '203.0.113.42',
      pid: 4218,
      connected_since: '2026-12-30T08:50:00Z',
      current_activity: 'sftp-server /shared/releases',
    },
  ];

  return { accounts, sshKeys, sessions };
}

function renderWithProviders(ui: React.ReactElement) {
  const queryClient = createQueryClient();
  return render(
    <QueryClientProvider client={queryClient}>
      <ToastProvider>{ui}</ToastProvider>
    </QueryClientProvider>,
  );
}

describe('AccessManagerView & WebTerminalPane', () => {
  const originalWebSocket = globalThis.WebSocket;

  beforeEach(() => {
    clearCsrfToken();
    setCsrfToken('test-csrf-token');
    xtermInstances.length = 0;
    fitAddonInstances.length = 0;
    MockWebSocket.instances.length = 0;
    Object.defineProperty(globalThis, 'WebSocket', {
      configurable: true,
      writable: true,
      value: MockWebSocket,
    });
  });

  afterEach(() => {
    Object.defineProperty(globalThis, 'WebSocket', {
      configurable: true,
      writable: true,
      value: originalWebSocket,
    });
    vi.restoreAllMocks();
  });

  it('lists isolated SFTP/SSH/FTPS accounts with protocol pills, subpath, mode, quota, CIDRs, and status', async () => {
    const { accounts } = makeFixtures();

    const fetchMock = vi.fn<typeof fetch>(async (input) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url === '/api/v1/apps/app-123/access/accounts') {
        return jsonResponse(accounts);
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });
    vi.stubGlobal('fetch', fetchMock);

    renderWithProviders(
      <AccessManagerView appId="app-123" appName="storefront" primaryDomain="shop.example.com" />,
    );

    expect(await screen.findByText('deploy_sftp')).toBeInTheDocument();
    const table = screen.getByRole('table');
    expect(within(table).getByText('SFTP Chroot')).toBeInTheDocument();
    expect(within(table).getByText('/shared/releases')).toBeInTheDocument();
    expect(within(table).getByText('Read-Write')).toBeInTheDocument();
    expect(within(table).getByText('512 MB')).toBeInTheDocument();
    expect(within(table).getByText('2 CIDRs')).toBeInTheDocument();

    expect(within(table).getByText('readonly_ftp')).toBeInTheDocument();
    expect(within(table).getByText('FTPS TLS')).toBeInTheDocument();
    expect(within(table).getByText('Read-Only')).toBeInTheDocument();
    expect(within(table).getByText('Unlimited')).toBeInTheDocument();
    expect(within(table).getByText('Any IP')).toBeInTheDocument();
  });

  it('creates a new FTPS account with generated strong password, subpath, read-only, quota, and CIDR allowlist', async () => {
    const user = userEvent.setup();
    const state = makeFixtures();
    const captured: {
      body: Record<string, unknown> | null;
      headers: Headers | null;
      cache?: RequestCache;
    } = { body: null, headers: null };

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/apps/app-123/access/accounts' && method === 'GET') {
        return jsonResponse(state.accounts);
      }
      if (url === '/api/v1/apps/app-123/access/accounts' && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        captured.body = body;
        captured.headers = new Headers(init?.headers);
        captured.cache = init?.cache;
        const created: AccessAccount = {
          id: 'acc_03',
          app_id: 'app-123',
          username: String(body.username),
          protocol: body.protocol as AccessAccount['protocol'],
          home_subpath: String(body.home_subpath ?? ''),
          read_only: Boolean(body.read_only),
          has_password: Boolean(body.password),
          ip_allowlist: (body.ip_allowlist as string[]) ?? [],
          quota_mb: Number(body.quota_mb ?? 0),
          status: 'active',
          created_at: '2026-12-30T09:00:00Z',
          updated_at: '2026-12-30T09:00:00Z',
        };
        state.accounts = [...state.accounts, created];
        return jsonResponse(created, 201);
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });
    vi.stubGlobal('fetch', fetchMock);

    renderWithProviders(<AccessManagerView appId="app-123" appName="storefront" />);
    await screen.findByText('deploy_sftp');

    await user.click(screen.getByRole('button', { name: /new account/i }));
    const drawer = screen.getByRole('dialog', { name: /new isolated access account/i });

    await user.type(within(drawer).getByLabelText(/username/i), 'media_sync');
    await user.click(within(drawer).getByText('SFTP + FTPS'));
    await user.click(within(drawer).getByRole('button', { name: /generate strong password/i }));

    const pwInput = within(drawer).getByLabelText(/^password/i) as HTMLInputElement;
    expect(pwInput.value.length).toBeGreaterThanOrEqual(16);

    await user.type(within(drawer).getByLabelText(/locked home subpath/i), 'shared/media');
    await user.click(within(drawer).getByLabelText(/read-only access/i));

    const quotaInput = within(drawer).getByLabelText(/quota \(mb\)/i);
    await user.clear(quotaInput);
    await user.type(quotaInput, '1024');

    await user.type(
      within(drawer).getByLabelText(/ip \/ cidr allowlist/i),
      '198.51.100.5/32, 10.20.0.0/16',
    );

    await user.click(within(drawer).getByRole('button', { name: /create account/i }));

    expect(await screen.findByText('media_sync')).toBeInTheDocument();
    expect(screen.getByText('SFTP + FTPS')).toBeInTheDocument();
    expect(screen.getByText('/shared/media')).toBeInTheDocument();
    expect(screen.getByText('1,024 MB')).toBeInTheDocument();

    expect(captured.headers?.get('X-CSRF-Token')).toBe('test-csrf-token');
    expect(captured.cache).toBe('no-store');
    expect(captured.body).toMatchObject({
      username: 'media_sync',
      protocol: 'sftp_ftps',
      home_subpath: 'shared/media',
      read_only: true,
      quota_mb: 1024,
      ip_allowlist: ['198.51.100.5/32', '10.20.0.0/16'],
    });
    expect(typeof captured.body?.password).toBe('string');
  });

  it('rotates an account password and displays the one-time CopyField reveal', async () => {
    const user = userEvent.setup();
    const state = makeFixtures();
    let rotateCalled = false;

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/apps/app-123/access/accounts' && method === 'GET') {
        return jsonResponse(state.accounts);
      }
      if (url === '/api/v1/apps/app-123/access/accounts/acc_01/rotate-password' && method === 'POST') {
        rotateCalled = true;
        expect(new Headers(init?.headers).get('X-CSRF-Token')).toBe('test-csrf-token');
        expect(init?.cache).toBe('no-store');
        return jsonResponse({
          account_id: 'acc_01',
          username: 'deploy_sftp',
          password: 'OneTime#SecretPassword99!',
          rotated_at: '2026-12-30T09:10:00Z',
        });
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });
    vi.stubGlobal('fetch', fetchMock);

    renderWithProviders(<AccessManagerView appId="app-123" />);
    await screen.findByText('deploy_sftp');

    await user.click(screen.getByRole('button', { name: /rotate password for deploy_sftp/i }));
    const modal = screen.getByRole('dialog', { name: /rotate password/i });
    await user.click(within(modal).getByRole('button', { name: /confirm rotation/i }));

    expect(await screen.findByText('OneTime#SecretPassword99!')).toBeInTheDocument();
    expect(screen.getByText(/shown once — never stored or cached/i)).toBeInTheDocument();
    expect(rotateCalled).toBe(true);

    // Closing the modal wipes the one-time secret from view.
    await user.click(screen.getByRole('button', { name: /done — i've copied it/i }));
    await waitFor(() => {
      expect(screen.queryByText('OneTime#SecretPassword99!')).not.toBeInTheDocument();
    });
  });

  it('downloads password-less FileZilla XML profile with Content-Disposition filename', async () => {
    const user = userEvent.setup();
    const state = makeFixtures();

    const createObjectURL = vi.fn(() => 'blob:mock-filezilla-url');
    const revokeObjectURL = vi.fn();
    Object.defineProperty(URL, 'createObjectURL', {
      configurable: true,
      writable: true,
      value: createObjectURL,
    });
    Object.defineProperty(URL, 'revokeObjectURL', {
      configurable: true,
      writable: true,
      value: revokeObjectURL,
    });

    const anchorClicks: Array<{ href: string; download: string }> = [];
    const clickSpy = vi
      .spyOn(HTMLAnchorElement.prototype, 'click')
      .mockImplementation(function (this: HTMLAnchorElement) {
        anchorClicks.push({ href: this.href, download: this.download });
      });

    const sampleXml = `<?xml version="1.0" encoding="UTF-8"?>\n<FileZilla3 version="3.67.0"><Servers><Server><User>deploy_sftp</User><Logontype>2</Logontype></Server></Servers></FileZilla3>`;

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url === '/api/v1/apps/app-123/access/accounts') {
        return jsonResponse(state.accounts);
      }
      if (url === '/api/v1/apps/app-123/access/accounts/acc_01/filezilla') {
        expect(init?.credentials).toBe('include');
        expect(init?.cache).toBe('no-store');
        return xmlResponse(sampleXml, 'filezilla-deploy_sftp.xml');
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });
    vi.stubGlobal('fetch', fetchMock);

    renderWithProviders(<AccessManagerView appId="app-123" />);
    await screen.findByText('deploy_sftp');

    await user.click(screen.getByRole('button', { name: /export filezilla xml for deploy_sftp/i }));

    await waitFor(() => {
      expect(createObjectURL).toHaveBeenCalledTimes(1);
      expect(clickSpy).toHaveBeenCalledTimes(1);
    });
    expect(anchorClicks[0]).toEqual({
      href: 'blob:mock-filezilla-url',
      download: 'filezilla-deploy_sftp.xml',
    });
  });

  it('suspends and deletes an account via confirmation modals', async () => {
    const user = userEvent.setup();
    const state = makeFixtures();

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/apps/app-123/access/accounts' && method === 'GET') {
        return jsonResponse(state.accounts);
      }
      if (url === '/api/v1/apps/app-123/access/accounts/acc_01' && method === 'PATCH') {
        const body = JSON.parse(String(init?.body ?? '{}')) as { status?: AccessAccount['status'] };
        state.accounts = state.accounts.map((a) =>
          a.id === 'acc_01' ? { ...a, status: body.status ?? a.status } : a,
        );
        return jsonResponse(state.accounts[0]);
      }
      if (url === '/api/v1/apps/app-123/access/accounts/acc_02' && method === 'DELETE') {
        state.accounts = state.accounts.filter((a) => a.id !== 'acc_02');
        return new Response(null, { status: 204 });
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });
    vi.stubGlobal('fetch', fetchMock);

    renderWithProviders(<AccessManagerView appId="app-123" />);
    await screen.findByText('deploy_sftp');

    // Suspend acc_01
    await user.click(screen.getByRole('button', { name: /suspend deploy_sftp/i }));
    const suspendDialog = screen.getByRole('dialog', { name: /suspend deploy_sftp/i });
    await user.click(within(suspendDialog).getByRole('button', { name: /confirm suspend/i }));
    expect(await screen.findByText('suspended')).toBeInTheDocument();

    // Delete acc_02
    await user.click(screen.getByRole('button', { name: /delete readonly_ftp/i }));
    const deleteDialog = screen.getByRole('dialog', { name: /delete account readonly_ftp/i });
    await user.click(within(deleteDialog).getByRole('button', { name: /delete account/i }));

    await waitFor(() => {
      expect(screen.queryByText('readonly_ftp')).not.toBeInTheDocument();
    });
  });

  it('adds and revokes SSH public keys with SHA256 fingerprint CopyField', async () => {
    const user = userEvent.setup();
    const state = makeFixtures();

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/apps/app-123/access/accounts' && method === 'GET') {
        return jsonResponse(state.accounts);
      }
      if (url === '/api/v1/apps/app-123/access/ssh-keys' && method === 'GET') {
        expect(init?.cache).toBe('no-store');
        return jsonResponse(state.sshKeys);
      }
      if (url === '/api/v1/apps/app-123/access/ssh-keys' && method === 'POST') {
        expect(new Headers(init?.headers).get('X-CSRF-Token')).toBe('test-csrf-token');
        expect(init?.cache).toBe('no-store');
        const body = JSON.parse(String(init?.body ?? '{}')) as {
          account_id: string;
          label: string;
          public_key: string;
        };
        const created: SSHKey = {
          id: 'sshk_02',
          account_id: body.account_id,
          app_id: 'app-123',
          label: body.label,
          public_key: body.public_key,
          fingerprint_sha256: 'SHA256:newWorkstationKeyFingerprint999',
          key_type: 'ssh-ed25519',
          created_at: '2026-12-30T09:20:00Z',
        };
        state.sshKeys = [...state.sshKeys, created];
        return jsonResponse(created, 201);
      }
      if (url === '/api/v1/apps/app-123/access/ssh-keys/sshk_02' && method === 'DELETE') {
        expect(new Headers(init?.headers).get('X-CSRF-Token')).toBe('test-csrf-token');
        state.sshKeys = state.sshKeys.filter((k) => k.id !== 'sshk_02');
        return new Response(null, { status: 204 });
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });
    vi.stubGlobal('fetch', fetchMock);

    renderWithProviders(<AccessManagerView appId="app-123" />);
    await screen.findByText('deploy_sftp');

    await user.click(screen.getByRole('tab', { name: /ssh keys/i }));
    expect(await screen.findByText('Release Bot Ed25519')).toBeInTheDocument();
    expect(screen.getByText('SHA256:abcDEF1234567890fingerprintXYZ')).toBeInTheDocument();

    // Add new Ed25519 SSH key
    await user.click(screen.getByRole('button', { name: /add ssh key/i }));
    const drawer = screen.getByRole('dialog', { name: /add ssh public key/i });
    await user.selectOptions(within(drawer).getByLabelText(/target account/i), 'acc_01');
    await user.type(within(drawer).getByLabelText(/key label/i), 'Dev Laptop');
    await user.type(
      within(drawer).getByLabelText(/openssh public key/i),
      'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockLaptopKeyData dev@laptop',
    );
    await user.click(within(drawer).getByRole('button', { name: /authorize key/i }));

    expect(await screen.findByText('Dev Laptop')).toBeInTheDocument();
    expect(screen.getByText('SHA256:newWorkstationKeyFingerprint999')).toBeInTheDocument();

    // Revoke the newly added key
    await user.click(screen.getByRole('button', { name: /revoke ssh key dev laptop/i }));
    const revokeModal = screen.getByRole('dialog', { name: /revoke ssh key/i });
    await user.click(within(revokeModal).getByRole('button', { name: /confirm revoke/i }));

    await waitFor(() => {
      expect(screen.queryByText('Dev Laptop')).not.toBeInTheDocument();
    });
  });

  it('lists active sessions and kicks a live session with 1-click Kick Session button', async () => {
    const user = userEvent.setup();
    const state = makeFixtures();
    let kickedBody: Record<string, unknown> | null = null;

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/apps/app-123/access/accounts' && method === 'GET') {
        return jsonResponse(state.accounts);
      }
      if (url === '/api/v1/apps/app-123/access/sessions' && method === 'GET') {
        expect(init?.cache).toBe('no-store');
        return jsonResponse(state.sessions);
      }
      if (url === '/api/v1/apps/app-123/access/sessions/4218/kick' && method === 'POST') {
        expect(new Headers(init?.headers).get('X-CSRF-Token')).toBe('test-csrf-token');
        expect(init?.cache).toBe('no-store');
        kickedBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        state.sessions = [];
        return jsonResponse({
          pid: 4218,
          terminated: true,
          message: 'Session terminated',
        });
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });
    vi.stubGlobal('fetch', fetchMock);

    renderWithProviders(<AccessManagerView appId="app-123" />);
    await screen.findByText('deploy_sftp');

    await user.click(screen.getByRole('tab', { name: /active sessions/i }));
    expect(await screen.findByText('4218')).toBeInTheDocument();
    expect(screen.getByText('203.0.113.42')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /kick session pid 4218/i }));

    expect(await screen.findByText(/no active sessions right now/i)).toBeInTheDocument();
    expect(kickedBody).toEqual({
      session_id: 'sess-4218',
      username: 'deploy_sftp',
      protocol: 'sftp',
    });
  });

  it('renders the Web Terminal tab safely in jsdom, bridges WebSocket input/output/resize/exit, and cleans up on unmount', async () => {
    const user = userEvent.setup();
    const state = makeFixtures();

    const fetchMock = vi.fn<typeof fetch>(async (input) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url === '/api/v1/apps/app-123/access/accounts') {
        return jsonResponse(state.accounts);
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });
    vi.stubGlobal('fetch', fetchMock);

    const { unmount } = renderWithProviders(
      <AccessManagerView appId="app-123" appName="storefront" />,
    );
    await screen.findByText('deploy_sftp');

    await user.click(screen.getByRole('tab', { name: /web terminal/i }));

    await waitFor(() => {
      expect(MockWebSocket.instances.length).toBe(1);
      expect(xtermInstances.length).toBe(1);
    });

    const ws = MockWebSocket.instances[0];
    const term = xtermInstances[0];

    expect(ws.url).toContain('/api/v1/apps/app-123/terminal/ws');
    expect(ws.url).toMatch(/^wss?:\/\//);
    expect(screen.getByText('Connecting')).toBeInTheDocument();
    expect(screen.getByText(/isolated uid:/i)).toBeInTheDocument();

    // Open socket -> status Connected & sends initial resize frame
    act(() => {
      ws.simulateOpen();
    });
    expect(screen.getByText('Connected')).toBeInTheDocument();
    expect(ws.sent.map((m) => JSON.parse(m))).toContainEqual({
      type: 'resize',
      cols: 80,
      rows: 24,
    });

    // User keystroke -> sends {"type":"input","data":"ls -la\r"}
    act(() => {
      term.emitData('ls -la\r');
    });
    expect(ws.sent.map((m) => JSON.parse(m))).toContainEqual({
      type: 'input',
      data: 'ls -la\r',
    });

    // Resize -> sends {"type":"resize","cols":120,"rows":36}
    act(() => {
      term.emitResize({ cols: 120, rows: 36 });
    });
    expect(ws.sent.map((m) => JSON.parse(m))).toContainEqual({
      type: 'resize',
      cols: 120,
      rows: 36,
    });

    // Server output -> written to xterm
    act(() => {
      ws.simulateServerMessage({ type: 'output', data: 'index.php\r\n' });
    });
    expect(term.write).toHaveBeenCalledWith('index.php\r\n');

    // Clear & Expand/Collapse chrome buttons
    await user.click(screen.getByRole('button', { name: /^clear$/i }));
    expect(term.clear).toHaveBeenCalledTimes(1);

    await user.click(screen.getByRole('button', { name: /expand terminal height/i }));
    expect(screen.getByRole('button', { name: /collapse terminal height/i })).toBeInTheDocument();

    // Server exit frame -> clean Disconnected badge + exit code banner
    act(() => {
      ws.simulateServerMessage({ type: 'exit', code: 0 });
    });
    expect(screen.getByText('Disconnected')).toBeInTheDocument();
    expect(screen.getByText(/shell session exited with code 0/i)).toBeInTheDocument();
    expect(term.write).toHaveBeenCalledWith(expect.stringContaining('[Process exited with code 0]'));

    // Reconnect opens a new WebSocket
    await user.click(screen.getByRole('button', { name: /^reconnect$/i }));
    await waitFor(() => {
      expect(MockWebSocket.instances.length).toBe(2);
    });

    // Clean unmount disposes xterm & closes WebSocket
    const activeWs = MockWebSocket.instances[1];
    const activeTerm = xtermInstances[1];
    unmount();
    expect(activeWs.close).toHaveBeenCalled();
    expect(activeTerm.dispose).toHaveBeenCalled();
  });

  it('builds WebSocket URL with ws/wss protocol and encoded query params', () => {
    const url = getTerminalWebSocketURL('app/with space', {
      username: 'deploy_sftp',
      working_dir: 'current/public',
      cols: 100,
      rows: 30,
    });
    expect(url).toMatch(/^wss?:\/\/.+\/api\/v1\/apps\/app%2Fwith%20space\/terminal\/ws\?/);
    expect(url).toContain('username=deploy_sftp');
    expect(url).toContain('working_dir=current%2Fpublic');
    expect(url).toContain('cols=100');
    expect(url).toContain('rows=30');
  });

  it('handles missing WebSocket gracefully when rendering WebTerminalPane directly', async () => {
    Object.defineProperty(globalThis, 'WebSocket', {
      configurable: true,
      writable: true,
      value: undefined,
    });

    render(<WebTerminalPane appId="app-123" appName="storefront" />);
    expect(
      await screen.findByText(/websocket is unavailable in this browser environment/i),
    ).toBeInTheDocument();
    expect(screen.getByText('Disconnected')).toBeInTheDocument();
  });

  it('displays server error frames cleanly and blocks reserved usernames in New Account form', async () => {
    const user = userEvent.setup();
    const state = makeFixtures();
    const fetchMock = vi.fn<typeof fetch>(async (input) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url === '/api/v1/apps/app-123/access/accounts') {
        return jsonResponse(state.accounts);
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });
    vi.stubGlobal('fetch', fetchMock);

    renderWithProviders(<AccessManagerView appId="app-123" appName="storefront" />);
    await screen.findByText('deploy_sftp');

    // Reserved username rejected client-side before POST
    await user.click(screen.getByRole('button', { name: /new account/i }));
    const drawer = screen.getByRole('dialog', { name: /new isolated access account/i });
    await user.type(within(drawer).getByLabelText(/username/i), 'root');
    await user.click(within(drawer).getByRole('button', { name: /create account/i }));
    expect(await within(drawer).findByText(/reserved by the host/i)).toBeInTheDocument();
    await user.click(within(drawer).getByRole('button', { name: /cancel/i }));

    // Server error frame in WebTerminalPane
    await user.click(screen.getByRole('tab', { name: /web terminal/i }));
    await waitFor(() => {
      expect(MockWebSocket.instances.length).toBe(1);
    });
    const ws = MockWebSocket.instances[0];
    act(() => {
      ws.simulateOpen();
      ws.simulateServerMessage({ type: 'error', error: 'node agent stream interrupted' });
    });
    expect(screen.getByText('node agent stream interrupted')).toBeInTheDocument();
  });
});
