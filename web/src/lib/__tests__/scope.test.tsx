import { describe, it, expect } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClientProvider } from '@tanstack/react-query';
import {
  computeEffectiveScope,
  matchesActiveScope,
  ScopeProvider,
  useScope,
} from '../scope';
import { ScopeSwitcher } from '../../components/ScopeSwitcher';
import { Layout } from '../../components/Layout';
import { createQueryClient } from '../queryClient';
import type { RoleBinding, SessionResponse, Subzone, Zone } from '../types';

const zoneA: Zone = {
  id: 'zone-a',
  slug: 'acme',
  name: 'Acme Corp',
  status: 'active',
  allowed_domains: ['acme.example'],
  quota: { max_apps: 20, cpu_millicores: 4000, memory_mb: 8192, disk_gb: 100 },
  created_at: '2026-12-29T00:00:00Z',
  updated_at: '2026-12-29T00:00:00Z',
};

const zoneB: Zone = {
  id: 'zone-b',
  slug: 'beta',
  name: 'Beta Labs',
  status: 'active',
  allowed_domains: ['beta.example'],
  quota: { max_apps: 10, cpu_millicores: 2000, memory_mb: 4096, disk_gb: 50 },
  created_at: '2026-12-29T00:00:00Z',
  updated_at: '2026-12-29T00:00:00Z',
};

const subA1: Subzone = {
  id: 'sub-a1',
  zone_id: 'zone-a',
  slug: 'payments',
  name: 'Payments Team',
  status: 'active',
  allowed_domains: ['pay.acme.example'],
  quota: { max_apps: 5, cpu_millicores: 1000, memory_mb: 2048, disk_gb: 20 },
  created_at: '2026-12-29T00:00:00Z',
  updated_at: '2026-12-29T00:00:00Z',
};

const subA2: Subzone = {
  id: 'sub-a2',
  zone_id: 'zone-a',
  slug: 'marketing',
  name: 'Marketing Team',
  status: 'active',
  allowed_domains: ['mkt.acme.example'],
  quota: { max_apps: 5, cpu_millicores: 1000, memory_mb: 2048, disk_gb: 20 },
  created_at: '2026-12-29T00:00:00Z',
  updated_at: '2026-12-29T00:00:00Z',
};

const allZones = [zoneA, zoneB];
const allSubzones = [subA1, subA2];

function ScopeInspector() {
  const { activeScope } = useScope();
  return <output data-testid="active-scope">{JSON.stringify(activeScope)}</output>;
}

describe('computeEffectiveScope & ScopeSwitcher (4-scope fail-closed RBAC)', () => {
  it('global_admin sees All Scopes, all zones/subzones, and Admin tabs', () => {
    const bindings: RoleBinding[] = [
      {
        id: 'rb-1',
        user_id: 'u-admin',
        scope_type: 'global',
        role: 'global_admin',
        created_at: '2026-12-29T00:00:00Z',
      },
    ];

    const eff = computeEffectiveScope(bindings, allZones, allSubzones);
    expect(eff.isGlobalAdmin).toBe(true);
    expect(eff.canSelectAllScopes).toBe(true);
    expect(eff.canViewAdminTabs).toBe(true);
    expect(eff.visibleZones.map((z) => z.zone.id)).toEqual(['zone-a', 'zone-b']);
    expect(eff.visibleSubzones.map((s) => s.id)).toEqual(['sub-a1', 'sub-a2']);
  });

  it('zone_only(Z) sees Zone Z direct scope ONLY and NEVER shows child Subzones or admin tabs', () => {
    const bindings: RoleBinding[] = [
      {
        id: 'rb-2',
        user_id: 'u-zone-only',
        scope_type: 'zone_only',
        zone_id: 'zone-a',
        role: 'operator',
        created_at: '2026-12-29T00:00:00Z',
      },
    ];

    const eff = computeEffectiveScope(bindings, allZones, allSubzones);
    expect(eff.isGlobalAdmin).toBe(false);
    expect(eff.canSelectAllScopes).toBe(false);
    expect(eff.canViewAdminTabs).toBe(false);
    expect(eff.visibleZones).toHaveLength(1);
    expect(eff.visibleZones[0].zone.id).toBe('zone-a');
    expect(eff.visibleZones[0].mode).toBe('direct_only');
    expect(eff.visibleSubzones).toEqual([]);

    // Active scope enforces direct-only filtering (rejects child subzone apps!)
    expect(
      matchesActiveScope({ kind: 'zone', zoneId: 'zone-a', mode: 'direct_only' }, eff, {
        zone_id: 'zone-a',
        subzone_id: null,
      }),
    ).toBe(true);
    expect(
      matchesActiveScope({ kind: 'zone', zoneId: 'zone-a', mode: 'direct_only' }, eff, {
        zone_id: 'zone-a',
        subzone_id: 'sub-a1',
      }),
    ).toBe(false);
  });

  it('subzone_only(Z, S1) sees Subzone S1 ONLY and NEVER exposes parent Zone Z or sibling Subzone S2', () => {
    const bindings: RoleBinding[] = [
      {
        id: 'rb-3',
        user_id: 'u-sub-only',
        scope_type: 'subzone_only',
        zone_id: 'zone-a',
        subzone_id: 'sub-a1',
        role: 'owner',
        created_at: '2026-12-29T00:00:00Z',
      },
    ];

    const eff = computeEffectiveScope(bindings, allZones, allSubzones);
    expect(eff.isGlobalAdmin).toBe(false);
    expect(eff.canSelectAllScopes).toBe(false);
    expect(eff.canViewAdminTabs).toBe(false);
    expect(eff.visibleZones).toEqual([]);
    expect(eff.canViewZoneSettings('zone-a')).toBe(false);
    expect(eff.visibleSubzones.map((s) => s.id)).toEqual(['sub-a1']);

    // Rejects direct Zone A resources and sibling Subzone A2
    expect(
      matchesActiveScope({ kind: 'subzone', zoneId: 'zone-a', subzoneId: 'sub-a1' }, eff, {
        zone_id: 'zone-a',
        subzone_id: null,
      }),
    ).toBe(false);
    expect(
      matchesActiveScope({ kind: 'subzone', zoneId: 'zone-a', subzoneId: 'sub-a1' }, eff, {
        zone_id: 'zone-a',
        subzone_id: 'sub-a2',
      }),
    ).toBe(false);
    expect(
      matchesActiveScope({ kind: 'subzone', zoneId: 'zone-a', subzoneId: 'sub-a1' }, eff, {
        zone_id: 'zone-a',
        subzone_id: 'sub-a1',
      }),
    ).toBe(true);
  });

  it('composable zone_only(Z) + subzone_only(Z, S1) shows EXACT union and hides sibling S2', async () => {
    const bindings: RoleBinding[] = [
      {
        id: 'rb-4',
        user_id: 'u-combo',
        scope_type: 'zone_only',
        zone_id: 'zone-a',
        role: 'operator',
        created_at: '2026-12-29T00:00:00Z',
      },
      {
        id: 'rb-5',
        user_id: 'u-combo',
        scope_type: 'subzone_only',
        zone_id: 'zone-a',
        subzone_id: 'sub-a1',
        role: 'owner',
        created_at: '2026-12-29T00:00:00Z',
      },
    ];

    const eff = computeEffectiveScope(bindings, allZones, allSubzones);
    expect(eff.canSelectAllScopes).toBe(false);
    expect(eff.canViewAdminTabs).toBe(false);
    expect(eff.visibleZones.map((z) => ({ id: z.zone.id, mode: z.mode }))).toEqual([
      { id: 'zone-a', mode: 'direct_only' },
    ]);
    expect(eff.visibleSubzones.map((s) => s.id)).toEqual(['sub-a1']);

    const queryClient = createQueryClient();
    const user = userEvent.setup();

    render(
      <QueryClientProvider client={queryClient}>
        <ScopeProvider
          userId="u-combo"
          initialBindings={bindings}
          initialZones={allZones}
          initialSubzones={allSubzones}
        >
          <ScopeSwitcher />
          <ScopeInspector />
        </ScopeProvider>
      </QueryClientProvider>,
    );

    const select = screen.getByLabelText(/active scope/i) as HTMLSelectElement;
    const optionTexts = Array.from(select.options).map((o) => o.textContent ?? '');

    expect(optionTexts.some((t) => /All Scopes/i.test(t))).toBe(false);
    expect(optionTexts.some((t) => /Acme Corp.*Direct Only/i.test(t))).toBe(true);
    expect(optionTexts.some((t) => /Payments Team/i.test(t))).toBe(true);
    // Sibling subzone and unauthorized zone MUST NOT appear!
    expect(optionTexts.some((t) => /Marketing Team/i.test(t))).toBe(false);
    expect(optionTexts.some((t) => /Beta Labs/i.test(t))).toBe(false);

    // Switching from Zone A (direct only) to Subzone S1 updates context cleanly
    await user.selectOptions(select, 'subzone:zone-a:sub-a1');
    expect(screen.getByTestId('active-scope').textContent).toBe(
      JSON.stringify({ kind: 'subzone', zoneId: 'zone-a', subzoneId: 'sub-a1' }),
    );
  });

  it('zone_cascade(Z) sees Zone Z (cascade) and all child Subzones S1 and S2', () => {
    const bindings: RoleBinding[] = [
      {
        id: 'rb-6',
        user_id: 'u-cascade',
        scope_type: 'zone_cascade',
        zone_id: 'zone-a',
        role: 'owner',
        created_at: '2026-12-29T00:00:00Z',
      },
    ];

    const eff = computeEffectiveScope(bindings, allZones, allSubzones);
    expect(eff.canSelectAllScopes).toBe(false);
    expect(eff.canViewAdminTabs).toBe(false);
    expect(eff.visibleZones).toHaveLength(1);
    expect(eff.visibleZones[0].mode).toBe('cascade');
    expect(eff.visibleSubzones.map((s) => s.id)).toEqual(['sub-a1', 'sub-a2']);
  });

  it('Layout renders Admin tabs (Nodes, Runtimes, Zones & RBAC) ONLY for global_admin and hides them for scoped users', () => {
    const session: SessionResponse = {
      user_id: 'u-1',
      email: 'user@example.com',
      auth_method: 'session',
    };

    const qcAdmin = createQueryClient();
    const { unmount } = render(
      <QueryClientProvider client={qcAdmin}>
        <ScopeProvider
          userId="u-1"
          initialBindings={[
            {
              id: 'rb-admin',
              user_id: 'u-1',
              scope_type: 'global',
              role: 'global_admin',
              created_at: '2026-12-29T00:00:00Z',
            },
          ]}
          initialZones={allZones}
          initialSubzones={allSubzones}
        >
          <Layout session={session} activeRoute="apps" onNavigate={() => {}}>
            <div>Body</div>
          </Layout>
        </ScopeProvider>
      </QueryClientProvider>,
    );

    expect(screen.getByRole('button', { name: 'Zones & Access' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Runtimes' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Nodes' })).toBeInTheDocument();
    unmount();

    const qcScoped = createQueryClient();
    render(
      <QueryClientProvider client={qcScoped}>
        <ScopeProvider
          userId="u-1"
          initialBindings={[
            {
              id: 'rb-sub',
              user_id: 'u-1',
              scope_type: 'subzone_only',
              zone_id: 'zone-a',
              subzone_id: 'sub-a1',
              role: 'owner',
              created_at: '2026-12-29T00:00:00Z',
            },
          ]}
          initialZones={allZones}
          initialSubzones={allSubzones}
        >
          <Layout session={session} activeRoute="apps" onNavigate={() => {}}>
            <div>Body</div>
          </Layout>
        </ScopeProvider>
      </QueryClientProvider>,
    );

    expect(screen.queryByRole('button', { name: 'Zones & Access' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Runtimes' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Nodes' })).not.toBeInTheDocument();
  });
});
