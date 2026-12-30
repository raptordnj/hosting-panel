import { beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClientProvider } from '@tanstack/react-query';
import { clearCsrfToken, setCsrfToken } from '../../../lib/api';
import { createQueryClient } from '../../../lib/queryClient';
import { ToastProvider } from '../../../components/ui';
import { DomainsAndSSLView } from '../DomainsAndSSLView';
import { NginxStudioView } from '../NginxStudioView';
import type {
  Certificate,
  NginxSettings,
  NginxValidationResult,
  Redirect,
} from '../domainsApi';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function renderWithProviders(ui: React.ReactNode) {
  const queryClient = createQueryClient();
  return render(
    <QueryClientProvider client={queryClient}>
      <ToastProvider>{ui}</ToastProvider>
    </QueryClientProvider>,
  );
}

const nowMs = Date.now();
const daysFromNow = (days: number) => new Date(nowMs + days * 86_400_000).toISOString();

const baseCerts: Certificate[] = [
  {
    id: 'cert-green',
    app_id: 'app-1',
    domain: 'app.example.com',
    issuer: 'letsencrypt',
    status: 'active',
    expires_at: daysFromNow(65),
    auto_renew: true,
    is_custom: false,
    force_https: true,
    hsts_enabled: true,
    has_private_key: true,
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-01T00:00:00Z',
  },
  {
    id: 'cert-amber',
    app_id: 'app-1',
    domain: 'api.example.com',
    issuer: 'DigiCert',
    status: 'expiring',
    expires_at: daysFromNow(7),
    auto_renew: false,
    is_custom: true,
    force_https: true,
    hsts_enabled: false,
    has_private_key: true,
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-01T00:00:00Z',
  },
  {
    id: 'cert-expired',
    app_id: 'app-1',
    domain: 'old.example.com',
    issuer: 'letsencrypt',
    status: 'expired',
    expires_at: daysFromNow(-3),
    auto_renew: false,
    is_custom: false,
    force_https: false,
    hsts_enabled: false,
    has_private_key: true,
    created_at: '2026-09-01T00:00:00Z',
    updated_at: '2026-12-01T00:00:00Z',
  },
];

const baseRedirects: Redirect[] = [
  {
    id: 'redir-1',
    app_id: 'app-1',
    source_host: 'www.example.com',
    source_path: '/blog',
    target_url: 'https://app.example.com/articles',
    status_code: 301,
    preserve_query: true,
    enabled: true,
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-01T00:00:00Z',
  },
];

const baseNginx: NginxSettings = {
  app_id: 'app-1',
  http2_enabled: true,
  http3_enabled: false,
  gzip_enabled: true,
  brotli_enabled: false,
  websocket_enabled: true,
  grpc_enabled: false,
  fastcgi_cache_enabled: false,
  cache_ttl_seconds: 60,
  rate_limit_rps: 0,
  client_max_body_mb: 64,
  custom_directives: 'add_header X-Frame-Options "SAMEORIGIN" always;',
  updated_at: '2026-12-20T00:00:00Z',
};

describe('DomainsAndSSLView & NginxStudioView', () => {
  beforeEach(() => {
    clearCsrfToken();
    setCsrfToken('test-csrf-token');
    vi.restoreAllMocks();
  });

  it('lists certificates with expiry countdown tiers and triggers Let\'s Encrypt ACME issuance', async () => {
    let certs = [...baseCerts];
    let acmePayload: Record<string, unknown> | null = null;
    let acmeCacheMode: RequestCache | undefined;

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';

      if (url === '/api/v1/apps/app-1/certificates' && method === 'GET') {
        return jsonResponse(certs);
      }
      if (url === '/api/v1/apps/app-1/redirects' && method === 'GET') {
        return jsonResponse(baseRedirects);
      }
      if (url === '/api/v1/apps/app-1/certificates/issue-acme' && method === 'POST') {
        acmePayload = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        acmeCacheMode = init?.cache;
        const issued: Certificate = {
          id: 'cert-acme-new',
          app_id: 'app-1',
          domain: String(acmePayload.domain ?? 'app.example.com'),
          issuer: 'letsencrypt',
          status: 'active',
          expires_at: daysFromNow(90),
          auto_renew: true,
          is_custom: false,
          force_https: true,
          hsts_enabled: false,
          has_private_key: true,
          created_at: '2026-12-30T00:00:00Z',
          updated_at: '2026-12-30T00:00:00Z',
        };
        certs = [...certs, issued];
        return jsonResponse(issued, 201);
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });
    vi.stubGlobal('fetch', fetchMock);

    const user = userEvent.setup();
    renderWithProviders(
      <DomainsAndSSLView
        appId="app-1"
        primaryDomain="app.example.com"
        domains={['api.example.com', 'shop.example.com']}
      />,
    );

    // Certificates rendered with issuer, expiry countdowns, and security badges
    expect(await screen.findByText('old.example.com')).toBeInTheDocument();
    expect(screen.getAllByText("Let's Encrypt").length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText('Custom')).toBeInTheDocument();
    expect(screen.getAllByText('Force HTTPS').length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText('HSTS')).toBeInTheDocument();

    // Verify expiry countdown badge tiers (green >30d, amber <=14d, red expired)
    const greenBadge = screen.getByText(/6[45]d left/);
    expect(greenBadge).toHaveAttribute('data-expiry-state', 'healthy');
    const amberBadge = screen.getByText(/[67]d left/);
    expect(amberBadge).toHaveAttribute('data-expiry-state', 'amber');
    const expiredBadge = screen.getByText('Expired');
    expect(expiredBadge).toHaveAttribute('data-expiry-state', 'expired');

    // Select shop.example.com and trigger ACME issuance
    await user.selectOptions(
      screen.getByLabelText(/target domain for acme issuance/i),
      'shop.example.com',
    );
    await user.click(screen.getByRole('button', { name: /issue let's encrypt acme/i }));

    await waitFor(() => {
      expect(acmePayload).not.toBeNull();
    });
    expect(acmePayload).toMatchObject({
      domain: 'shop.example.com',
      challenge_type: 'http-01',
      auto_renew: true,
      force_https: true,
    });
    expect(acmeCacheMode).toBe('no-store');
    expect(await screen.findByText(/90d left|89d left/)).toBeInTheDocument();
  });

  it('uploads a custom PEM certificate via Drawer and deletes a certificate', async () => {
    let certs: Certificate[] = [];
    let uploadPayload: Record<string, unknown> | null = null;
    let deletedId: string | null = null;

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';

      if (url === '/api/v1/apps/app-1/certificates' && method === 'GET') {
        return jsonResponse(certs);
      }
      if (url === '/api/v1/apps/app-1/redirects' && method === 'GET') {
        return jsonResponse([]);
      }
      if (url === '/api/v1/apps/app-1/certificates' && method === 'POST') {
        uploadPayload = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        const created: Certificate = {
          id: 'cert-custom-1',
          app_id: 'app-1',
          domain: String(uploadPayload.domain ?? 'secure.example.com'),
          issuer: 'Custom CA',
          status: 'active',
          expires_at: daysFromNow(180),
          auto_renew: false,
          is_custom: true,
          force_https: Boolean(uploadPayload.force_https),
          hsts_enabled: Boolean(uploadPayload.hsts_enabled),
          has_private_key: true,
          created_at: '2026-12-30T00:00:00Z',
          updated_at: '2026-12-30T00:00:00Z',
        };
        certs = [created];
        return jsonResponse(created, 201);
      }
      if (url === '/api/v1/apps/app-1/certificates/cert-custom-1' && method === 'DELETE') {
        deletedId = 'cert-custom-1';
        certs = [];
        return new Response(null, { status: 204 });
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });
    vi.stubGlobal('fetch', fetchMock);

    const user = userEvent.setup();
    renderWithProviders(<DomainsAndSSLView appId="app-1" primaryDomain="secure.example.com" />);

    expect(await screen.findByText(/no tls certificates configured/i)).toBeInTheDocument();

    await user.click(screen.getAllByRole('button', { name: /upload custom cert\/key/i })[0]);

    const dialog = screen.getByRole('dialog', { name: /upload custom ssl\/tls certificate/i });
    const certInput = within(dialog).getByLabelText(/certificate pem/i);
    const keyInput = within(dialog).getByLabelText(/private key pem/i);
    const hstsCheckbox = within(dialog).getByLabelText(/enable hsts header/i);

    await user.type(certInput, '-----BEGIN CERTIFICATE-----\nCERTDATA\n-----END CERTIFICATE-----');
    await user.type(keyInput, '-----BEGIN PRIVATE KEY-----\nKEYDATA\n-----END PRIVATE KEY-----');
    await user.click(hstsCheckbox);

    await user.click(within(dialog).getByRole('button', { name: /upload certificate/i }));

    await waitFor(() => {
      expect(uploadPayload).not.toBeNull();
    });
    expect(uploadPayload).toMatchObject({
      domain: 'secure.example.com',
      certificate_pem: '-----BEGIN CERTIFICATE-----\nCERTDATA\n-----END CERTIFICATE-----',
      private_key_pem: '-----BEGIN PRIVATE KEY-----\nKEYDATA\n-----END PRIVATE KEY-----',
      force_https: true,
      hsts_enabled: true,
    });

    // Newly uploaded custom cert appears in table
    expect(await screen.findByText('Custom')).toBeInTheDocument();
    expect(screen.getByText('HSTS')).toBeInTheDocument();

    // Delete certificate
    await user.click(screen.getByRole('button', { name: /delete certificate for secure\.example\.com/i }));
    await waitFor(() => {
      expect(deletedId).toBe('cert-custom-1');
    });
    expect(await screen.findByText(/no tls certificates configured/i)).toBeInTheDocument();
  });

  it('creates and deletes HTTP redirect rules via Drawer', async () => {
    let redirects: Redirect[] = [...baseRedirects];
    let createPayload: Record<string, unknown> | null = null;
    let deletedRedirectId: string | null = null;

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';

      if (url === '/api/v1/apps/app-1/certificates' && method === 'GET') {
        return jsonResponse([]);
      }
      if (url === '/api/v1/apps/app-1/redirects' && method === 'GET') {
        return jsonResponse(redirects);
      }
      if (url === '/api/v1/apps/app-1/redirects' && method === 'POST') {
        createPayload = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        const created: Redirect = {
          id: 'redir-2',
          app_id: 'app-1',
          source_host: String(createPayload.source_host ?? ''),
          source_path: String(createPayload.source_path ?? '/'),
          target_url: String(createPayload.target_url ?? ''),
          status_code: Number(createPayload.status_code ?? 301) as Redirect['status_code'],
          preserve_query: Boolean(createPayload.preserve_query),
          enabled: Boolean(createPayload.enabled),
          created_at: '2026-12-30T00:00:00Z',
          updated_at: '2026-12-30T00:00:00Z',
        };
        redirects = [...redirects, created];
        return jsonResponse(created, 201);
      }
      if (url === '/api/v1/apps/app-1/redirects/redir-2' && method === 'DELETE') {
        deletedRedirectId = 'redir-2';
        redirects = redirects.filter((r) => r.id !== 'redir-2');
        return new Response(null, { status: 204 });
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });
    vi.stubGlobal('fetch', fetchMock);

    const user = userEvent.setup();
    renderWithProviders(<DomainsAndSSLView appId="app-1" primaryDomain="app.example.com" />);

    expect(await screen.findByText('https://app.example.com/articles')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /add redirect/i }));

    const dialog = screen.getByRole('dialog', { name: /add http redirect/i });
    await user.type(within(dialog).getByLabelText(/source host/i), 'legacy.example.com');
    const pathInput = within(dialog).getByLabelText(/source path/i);
    await user.clear(pathInput);
    await user.type(pathInput, '/v1');
    await user.type(within(dialog).getByLabelText(/target url/i), 'https://app.example.com/v2');
    await user.selectOptions(within(dialog).getByLabelText(/http status code/i), '308');
    await user.click(within(dialog).getByRole('button', { name: /save redirect/i }));

    await waitFor(() => {
      expect(createPayload).not.toBeNull();
    });
    expect(createPayload).toMatchObject({
      source_host: 'legacy.example.com',
      source_path: '/v1',
      target_url: 'https://app.example.com/v2',
      status_code: 308,
      preserve_query: true,
      enabled: true,
    });

    expect(await screen.findByText('https://app.example.com/v2')).toBeInTheDocument();
    expect(screen.getByText('308')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /delete redirect \/v1/i }));
    await waitFor(() => {
      expect(deletedRedirectId).toBe('redir-2');
    });
  });

  it('toggles Nginx settings, runs live nginx -t validation (fail + pass), and saves config', async () => {
    let currentSettings: NginxSettings = { ...baseNginx };
    let validateCount = 0;
    let savedPayload: Record<string, unknown> | null = null;
    let validateCacheMode: RequestCache | undefined;

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';

      if (url === '/api/v1/apps/app-1/nginx' && method === 'GET') {
        return jsonResponse(currentSettings);
      }
      if (url === '/api/v1/apps/app-1/nginx/validate' && method === 'POST') {
        validateCount += 1;
        validateCacheMode = init?.cache;
        const body = JSON.parse(String(init?.body ?? '{}')) as Partial<NginxSettings>;
        const proposed: NginxSettings = { ...currentSettings, ...body };
        const result: NginxValidationResult =
          validateCount === 1
            ? {
                valid: false,
                validation_output: 'nginx: [emerg] unknown directive "bad_directive" in staged.conf:14',
                diff_preview: '',
                current_config: '',
                proposed_config: '',
                settings: proposed,
              }
            : {
                valid: true,
                validation_output: 'nginx: the configuration file /etc/nginx/staged.conf syntax is ok\nnginx: test is successful',
                config_sha256: 'abc123def456',
                diff_preview: '+    listen 443 quic;\n+    brotli on;',
                current_config: '',
                proposed_config: '',
                settings: proposed,
              };
        return jsonResponse(result, 200);
      }
      if (url === '/api/v1/apps/app-1/nginx' && method === 'PUT') {
        savedPayload = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        currentSettings = {
          ...currentSettings,
          ...(savedPayload as Partial<NginxSettings>),
          updated_at: '2026-12-30T10:00:00Z',
        };
        return jsonResponse(currentSettings, 200);
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });
    vi.stubGlobal('fetch', fetchMock);

    const user = userEvent.setup();
    renderWithProviders(<NginxStudioView appId="app-1" />);

    const http3Switch = await screen.findByRole('switch', { name: /http\/3 \(quic\)/i });
    expect(http3Switch).toHaveAttribute('aria-checked', 'false');

    // Toggle HTTP/3, Brotli, FastCGI Cache
    await user.click(http3Switch);
    await user.click(screen.getByRole('switch', { name: /brotli compression/i }));
    await user.click(screen.getByRole('switch', { name: /fastcgi \/ proxy cache/i }));

    // Edit numeric inputs
    const cacheTtl = screen.getByLabelText(/cache ttl \(seconds\)/i);
    await user.clear(cacheTtl);
    await user.type(cacheTtl, '120');

    const rateLimit = screen.getByLabelText(/rate limit \(req\/s\)/i);
    await user.clear(rateLimit);
    await user.type(rateLimit, '250');

    const maxBody = screen.getByLabelText(/client max body size \(mb\)/i);
    await user.clear(maxBody);
    await user.type(maxBody, '128');

    // Edit custom directives & test failing nginx -t first
    const directivesBox = screen.getByLabelText(/custom nginx directives/i);
    await user.clear(directivesBox);
    await user.type(directivesBox, 'bad_directive on;');

    await user.click(screen.getByRole('button', { name: /test config \(nginx -t\)/i }));
    const failBanner = await screen.findByRole('alert');
    expect(failBanner).toHaveAttribute('data-validation-status', 'failed');
    expect(failBanner).toHaveTextContent(/unknown directive "bad_directive"/i);
    expect(validateCacheMode).toBe('no-store');

    // Fix directives & re-run nginx -t -> pass
    await user.clear(directivesBox);
    await user.type(directivesBox, 'add_header X-Robots-Tag "noindex" always;');

    await user.click(screen.getByRole('button', { name: /test config \(nginx -t\)/i }));
    const passBanner = await screen.findByText(/nginx -t validation passed/i);
    expect(passBanner).toBeInTheDocument();
    expect(screen.getByText(/syntax is ok/i)).toBeInTheDocument();

    // Toggle diff preview
    await user.click(screen.getByRole('button', { name: /show diff preview/i }));
    expect(screen.getByText(/listen 443 quic;/i)).toBeInTheDocument();

    // Save & Apply
    await user.click(screen.getByRole('button', { name: /save & apply/i }));
    await waitFor(() => {
      expect(savedPayload).not.toBeNull();
    });
    expect(savedPayload).toMatchObject({
      http2_enabled: true,
      http3_enabled: true,
      gzip_enabled: true,
      brotli_enabled: true,
      websocket_enabled: true,
      grpc_enabled: false,
      fastcgi_cache_enabled: true,
      cache_ttl_seconds: 120,
      rate_limit_rps: 250,
      client_max_body_mb: 128,
      custom_directives: 'add_header X-Robots-Tag "noindex" always;',
    });
  });
});
