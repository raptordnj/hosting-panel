import { describe, it, expect, vi, beforeEach } from 'vitest';
import { createElement, type ReactNode } from 'react';
import { renderHook, act, waitFor } from '@testing-library/react';
import { QueryClientProvider } from '@tanstack/react-query';
import {
  api,
  ApiError,
  clearCsrfToken,
  getCsrfToken,
  isNoStorePath,
  setCsrfToken,
} from '../api';
import { createQueryClient, queryKeys, useApiMutation } from '../queryClient';

function jsonResponse(body: unknown, status = 200, contentType = 'application/json'): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': contentType },
  });
}

describe('api client (CSRF, no-store, RFC 9457, invalidation)', () => {
  beforeEach(() => {
    clearCsrfToken();
    vi.restoreAllMocks();
  });

  it('automatically fetches CSRF token from /api/v1/auth/csrf and injects X-CSRF-Token on mutating requests', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse({ csrf_token: 'csrf-secret-1' }))
      .mockResolvedValueOnce(
        jsonResponse(
          {
            id: 'z-1',
            slug: 'acme',
            name: 'Acme Zone',
            status: 'active',
            quota: { max_apps: 10, cpu_millicores: 2000, memory_mb: 4096, disk_gb: 50 },
            created_at: '2026-12-29T00:00:00Z',
            updated_at: '2026-12-29T00:00:00Z',
          },
          201,
        ),
      )
      .mockResolvedValueOnce(new Response(null, { status: 204 }));
    vi.stubGlobal('fetch', fetchMock);

    const created = await api.tenancy.createZone({
      slug: 'acme',
      name: 'Acme Zone',
      quota: { max_apps: 10, cpu_millicores: 2000, memory_mb: 4096, disk_gb: 50 },
    });

    expect(created.id).toBe('z-1');
    expect(fetchMock).toHaveBeenCalledTimes(2);

    // 1st call: CSRF fetch with credentials: 'include' and cache: 'no-store'
    const [csrfUrl, csrfInit] = fetchMock.mock.calls[0];
    expect(csrfUrl).toBe('/api/v1/auth/csrf');
    expect(csrfInit?.method).toBe('GET');
    expect(csrfInit?.credentials).toBe('include');
    expect(csrfInit?.cache).toBe('no-store');

    // 2nd call: POST /api/v1/zones with X-CSRF-Token header
    const [postUrl, postInit] = fetchMock.mock.calls[1];
    expect(postUrl).toBe('/api/v1/zones');
    expect(postInit?.method).toBe('POST');
    expect(postInit?.credentials).toBe('include');
    const postHeaders = new Headers(postInit?.headers);
    expect(postHeaders.get('X-CSRF-Token')).toBe('csrf-secret-1');

    // 3rd call: DELETE reuses cached CSRF token without re-fetching /api/v1/auth/csrf
    await api.tenancy.deleteZone('z-1');
    expect(fetchMock).toHaveBeenCalledTimes(3);
    const [delUrl, delInit] = fetchMock.mock.calls[2];
    expect(delUrl).toBe('/api/v1/zones/z-1');
    expect(delInit?.method).toBe('DELETE');
    expect(new Headers(delInit?.headers).get('X-CSRF-Token')).toBe('csrf-secret-1');
  });

  it('refreshes CSRF token once and retries when server responds 403 invalid CSRF token', async () => {
    setCsrfToken('stale-csrf');
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse(
          {
            type: 'about:blank',
            title: 'Forbidden',
            status: 403,
            detail: 'invalid or missing CSRF token',
          },
          403,
          'application/problem+json',
        ),
      )
      .mockResolvedValueOnce(jsonResponse({ csrf_token: 'fresh-csrf' }))
      .mockResolvedValueOnce(new Response(null, { status: 204 }));
    vi.stubGlobal('fetch', fetchMock);

    await api.tenancy.deleteRoleBinding('rb-99');

    expect(fetchMock).toHaveBeenCalledTimes(3);
    expect(new Headers(fetchMock.mock.calls[0][1]?.headers).get('X-CSRF-Token')).toBe('stale-csrf');
    expect(fetchMock.mock.calls[1][0]).toBe('/api/v1/auth/csrf');
    expect(new Headers(fetchMock.mock.calls[2][1]?.headers).get('X-CSRF-Token')).toBe('fresh-csrf');
    expect(getCsrfToken()).toBe('fresh-csrf');
  });

  it('login bypasses pre-auth CSRF fetch, uses cache: no-store, and primes CSRF token from response', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValueOnce(
      jsonResponse({
        user: {
          id: 'u-1',
          email: 'admin@example.com',
          display_name: 'Admin',
          status: 'active',
          created_at: '2026-12-29T00:00:00Z',
          updated_at: '2026-12-29T00:00:00Z',
        },
        session_id: 's-1',
        csrf_token: 'login-csrf-token',
        expires_at: '2026-12-30T00:00:00Z',
      }),
    );
    vi.stubGlobal('fetch', fetchMock);

    const res = await api.auth.login({ email: 'admin@example.com', password: 'secret' });
    expect(res.csrf_token).toBe('login-csrf-token');
    expect(getCsrfToken()).toBe('login-csrf-token');
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/auth/login');
    expect(fetchMock.mock.calls[0][1]?.cache).toBe('no-store');
    expect(fetchMock.mock.calls[0][1]?.credentials).toBe('include');
  });

  it('enforces cache: no-store on auth, secrets, process status, live metrics, and active alerts', async () => {
    expect(isNoStorePath('/api/v1/auth/session')).toBe(true);
    expect(isNoStorePath('/api/v1/auth/csrf')).toBe(true);
    expect(isNoStorePath('/api/v1/apps/app-1/secrets')).toBe(true);
    expect(isNoStorePath('/api/v1/apps/app-1/process/status')).toBe(true);
    expect(isNoStorePath('/api/v1/apps/app-1/metrics/live')).toBe(true);
    expect(isNoStorePath('/api/v1/alerts/active')).toBe(true);
    expect(isNoStorePath('/api/v1/apps/app-1/logs/stream?source=journald')).toBe(true);
    expect(isNoStorePath('/api/v1/runtimes/matrix')).toBe(false);
    expect(isNoStorePath('/api/v1/apps/app-1/metrics/summary?window=1h')).toBe(false);

    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse({ user_id: 'u-1', email: 'a@b.c', auth_method: 'session' }))
      .mockResolvedValueOnce(jsonResponse({ API_KEY: 'val' }))
      .mockResolvedValueOnce(jsonResponse({ unit_name: 'app.service', status: 'ACTIVE', active_state: 'active', sub_state: 'running', main_pid: 100, restart_count: 0, uptime_seconds: 50, last_exit_code: 0 }))
      .mockResolvedValueOnce(jsonResponse({ cpu_usage_usec: 10, memory_current_bytes: 100, memory_max_bytes: 200, oom_kill_count: 0, pids_current: 2, disk_usage_bytes: 1000, active_state: 'active', sub_state: 'running', restart_count: 0, collected_at_unix_ms: 1 }))
      .mockResolvedValueOnce(jsonResponse({ items: [] }));
    vi.stubGlobal('fetch', fetchMock);

    await api.auth.getSession();
    await api.apps.getDecryptedSecrets('app-1');
    await api.observability.getProcessStatus('app-1');
    await api.observability.getLiveMetrics('app-1');
    await api.observability.listActiveAlerts();

    for (const [, init] of fetchMock.mock.calls) {
      expect(init?.cache).toBe('no-store');
      expect(init?.credentials).toBe('include');
    }
  });

  it('throws typed RFC 9457 ApiError on application/problem+json failure responses', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValueOnce(
      jsonResponse(
        {
          type: 'about:blank',
          title: 'Quota Exceeded',
          status: 422,
          detail: 'subzone quota exceeds parent zone capacity',
        },
        422,
        'application/problem+json',
      ),
    );
    vi.stubGlobal('fetch', fetchMock);

    await expect(api.tenancy.listZones()).rejects.toMatchObject({
      name: 'ApiError',
      status: 422,
      title: 'Quota Exceeded',
      detail: 'subzone quota exceeds parent zone capacity',
      type: 'about:blank',
    });

    const fetchMock2 = vi.fn<typeof fetch>().mockResolvedValueOnce(
      jsonResponse(
        {
          type: 'about:blank',
          title: 'Not Found',
          status: 404,
          detail: 'requested resource was not found',
        },
        404,
        'application/problem+json',
      ),
    );
    vi.stubGlobal('fetch', fetchMock2);

    try {
      await api.apps.getApp('missing');
      expect.unreachable('should have thrown ApiError');
    } catch (err) {
      expect(err).toBeInstanceOf(ApiError);
      expect((err as ApiError).status).toBe(404);
      expect((err as ApiError).message).toContain('requested resource was not found');
    }
  });

  it('useApiMutation immediately invokes queryClient.invalidateQueries on mutation success', async () => {
    const queryClient = createQueryClient();
    const invalidateSpy = vi.spyOn(queryClient, 'invalidateQueries');

    const wrapper = ({ children }: { children: ReactNode }) =>
      createElement(QueryClientProvider, { client: queryClient }, children);

    const { result } = renderHook(
      () =>
        useApiMutation({
          mutationFn: async (name: string) => ({ id: 'z-new', name }),
          invalidateKeys: [queryKeys.tenancy.zones, queryKeys.tenancy.roleBindings()],
        }),
      { wrapper },
    );

    await act(async () => {
      await result.current.mutateAsync('Zone Alpha');
    });

    await waitFor(() => {
      expect(invalidateSpy).toHaveBeenCalledWith({ queryKey: queryKeys.tenancy.zones });
      expect(invalidateSpy).toHaveBeenCalledWith({ queryKey: queryKeys.tenancy.roleBindings() });
    });
  });
});
