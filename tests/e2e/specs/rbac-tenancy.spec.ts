import { test, expect, type Browser } from '@playwright/test';
import {
  LiveStack,
  attachZeroErrorGuards,
  type SeededApp,
  type SeededNode,
  type SeededUser,
} from '../helpers/live-stack';

test.describe('4-Scope Hierarchical RBAC & Multi-Tenancy Isolation', () => {
  let stack: LiveStack;
  let node: SeededNode;
  let userZoneOnly: SeededUser;
  let userSubzoneOnly: SeededUser;
  let userZoneCascade: SeededUser;

  test.beforeAll(async () => {
    stack = await LiveStack.start();
    node = await stack.enrollOnlineNode('node-rbac-primary');

    userZoneOnly = stack.createUser('zone-only@rbac.test', 'ZoneOnlyPass!2026', 'Zone Only Owner');
    userSubzoneOnly = stack.createUser(
      'subzone-only@rbac.test',
      'SubzoneOnlyPass!2026',
      'Subzone Only Owner',
    );
    userZoneCascade = stack.createUser(
      'zone-cascade@rbac.test',
      'ZoneCascadePass!2026',
      'Zone Cascade Owner',
    );
  });

  test.afterAll(async () => {
    await stack?.stop();
  });

  async function assertAdminRoutesBlocked(
    browser: Browser,
    user: SeededUser,
    expectedVisibleApps: string[],
    forbiddenApps: Array<{ name: string; id: string }>,
    extraCheck?: (page: import('@playwright/test').Page) => Promise<void>,
  ): Promise<void> {
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await context.newPage();
    // Allow only expected 403/404 browser network logs from non-admin Dashboard degradation & explicit IDOR probes;
    // uncaught JS pageerrors and any other console.error still fail immediately.
    const errors = attachZeroErrorGuards(page, {
      allowedConsoleErrorPatterns: [
        /status of 403 .*\/api\/v1\/(nodes|alerts)/,
        /status of 404 .*\/api\/v1\/(apps|zones)\//,
      ],
    });

    try {
      await stack.loginInBrowser(page, user.email, user.password);

      // Sidebar must NOT expose Server / Administration items to non-global_admin users
      const primaryNav = page.getByRole('navigation', { name: 'Primary' });
      await expect(primaryNav.getByRole('button', { name: 'Server' })).toHaveCount(0);
      await expect(primaryNav.getByRole('button', { name: 'Zones & Access' })).toHaveCount(0);
      await expect(primaryNav.getByRole('button', { name: 'Runtimes' })).toHaveCount(0);
      await expect(primaryNav.getByRole('button', { name: 'Nodes' })).toHaveCount(0);
      await expect(primaryNav.getByRole('button', { name: 'Services' })).toHaveCount(0);
      await expect(primaryNav.getByRole('button', { name: 'Security' })).toHaveCount(0);

      // Navigate to /apps (Sites) and verify ONLY authorized apps render in scope (zero cross-zone / cross-subzone leaks!)
      await primaryNav.getByRole('button', { name: 'Sites' }).click();
      await expect(page).toHaveURL(/\/apps$/);

      for (const appName of expectedVisibleApps) {
        await expect(page.getByRole('button', { name: appName, exact: true })).toBeVisible({
          timeout: 15_000,
        });
      }
      for (const forbidden of forbiddenApps) {
        await expect(page.getByRole('button', { name: forbidden.name, exact: true })).toHaveCount(
          0,
        );
      }

      // Direct API requests to out-of-scope apps from the browser session must fail-closed with 404 IDOR
      for (const forbidden of forbiddenApps) {
        const status = await page.evaluate(async (appId: string) => {
          const res = await fetch(`/api/v1/apps/${encodeURIComponent(appId)}`, {
            credentials: 'include',
          });
          return res.status;
        }, forbidden.id);
        expect(status).toBe(404);
      }

      if (extraCheck) {
        await extraCheck(page);
      }

      // Direct navigation to /tenancy, /runtimes, /nodes, and /services must be blocked by AdminRouteGate
      for (const adminPath of ['/tenancy', '/runtimes', '/nodes', '/services']) {
        await page.goto(`${stack.baseUrl}${adminPath}`, { waitUntil: 'domcontentloaded' });
        const alert = page.getByRole('alert');
        await expect(alert).toContainText('Administrator Access Required');
        await expect(alert).toContainText('global_admin');
      }

      errors.assertZeroErrors();
    } finally {
      await context.close();
    }
  }

  test('creates zones, subzones, and scoped bindings via /tenancy drawers and enforces strict zero-leak isolation, auto-hiding ScopeSwitcher, and AdminRouteGate', async ({
    page,
    browser,
  }) => {
    const adminErrors = attachZeroErrorGuards(page);
    await stack.loginInBrowser(page);

    const primaryNav = page.getByRole('navigation', { name: 'Primary' });

    // Open /tenancy via Server -> Zones & Access in 5-item sidebar
    await primaryNav.getByRole('button', { name: 'Zones & Access' }).click();
    await expect(
      page.getByRole('heading', { name: 'Zones, Subzones & Access Control' }),
    ).toBeVisible();

    const zonesInventory = page.locator('section[aria-label="Zones Inventory"]');
    const subzonesInventory = page.locator('section[aria-label="Subzones Inventory"]');
    const bindingsInventory = page.locator('section[aria-label="Role Bindings Inventory"]');

    // 1. Create Zone Alpha and Zone Beta via Drawer-first /tenancy UI
    const createZoneViaDrawer = async (input: {
      slug: string;
      name: string;
      domains: string;
      maxApps: string;
      cpu: string;
      mem: string;
      disk: string;
    }) => {
      await zonesInventory.getByRole('button', { name: 'Create Zone' }).first().click();
      const drawer = page.getByRole('dialog', { name: 'Create Zone' });
      await expect(drawer).toBeVisible();
      await drawer.locator('#create-zone-slug').fill(input.slug);
      await drawer.locator('#create-zone-name').fill(input.name);
      await drawer.locator('#create-zone-domains').fill(input.domains);
      await drawer.locator('#create-zone-max-apps').fill(input.maxApps);
      await drawer.locator('#create-zone-cpu').fill(input.cpu);
      await drawer.locator('#create-zone-mem').fill(input.mem);
      await drawer.locator('#create-zone-disk').fill(input.disk);
      await drawer.getByRole('button', { name: 'Create Zone' }).click();
      await expect(drawer).toHaveCount(0);
      await expect(zonesInventory).toContainText(input.name);
    };

    await createZoneViaDrawer({
      slug: 'alpha-corp',
      name: 'Alpha Corp',
      domains: 'alpha.test, *.alpha.test',
      maxApps: '20',
      cpu: '16000',
      mem: '32768',
      disk: '200',
    });

    await createZoneViaDrawer({
      slug: 'beta-corp',
      name: 'Beta Corp',
      domains: 'beta.test, *.beta.test',
      maxApps: '10',
      cpu: '8000',
      mem: '16384',
      disk: '100',
    });

    // Fetch created Zone IDs from the real API
    const zonesResp = await stack.adminApi<{ items: Array<{ id: string; slug: string }> }>(
      'GET',
      '/api/v1/zones',
    );
    const alphaZone = zonesResp.items.find((z) => z.slug === 'alpha-corp');
    const betaZone = zonesResp.items.find((z) => z.slug === 'beta-corp');
    expect(alphaZone).toBeDefined();
    expect(betaZone).toBeDefined();

    // 2. Create Subzones "payments" and "analytics" under Alpha Corp via Drawer
    await page.locator('#subzone-parent-filter').selectOption(alphaZone!.id);

    const createSubzoneViaDrawer = async (input: {
      slug: string;
      name: string;
      domains: string;
    }) => {
      await subzonesInventory.getByRole('button', { name: 'Create Subzone' }).first().click();
      const drawer = page.getByRole('dialog', { name: 'Create Subzone' });
      await expect(drawer).toBeVisible();
      await drawer.locator('#create-subzone-slug').fill(input.slug);
      await drawer.locator('#create-subzone-name').fill(input.name);
      await drawer.locator('#create-subzone-domains').fill(input.domains);
      await drawer.getByRole('button', { name: 'Create Subzone' }).click();
      await expect(drawer).toHaveCount(0);
      await expect(subzonesInventory).toContainText(input.name);
    };

    await createSubzoneViaDrawer({
      slug: 'payments',
      name: 'Alpha Payments',
      domains: '*.payments.alpha.test',
    });

    await createSubzoneViaDrawer({
      slug: 'analytics',
      name: 'Alpha Analytics',
      domains: '*.analytics.alpha.test',
    });

    const subzonesResp = await stack.adminApi<{ items: Array<{ id: string; slug: string }> }>(
      'GET',
      `/api/v1/zones/${encodeURIComponent(alphaZone!.id)}/subzones`,
    );
    const paymentsSubzone = subzonesResp.items.find((s) => s.slug === 'payments');
    const analyticsSubzone = subzonesResp.items.find((s) => s.slug === 'analytics');
    expect(paymentsSubzone).toBeDefined();
    expect(analyticsSubzone).toBeDefined();

    // 3. Assign zone_only, subzone_only, and zone_cascade bindings via Drawer
    const assignBindingViaDrawer = async (input: {
      userId: string;
      scopeType: 'zone_only' | 'subzone_only' | 'zone_cascade';
      role: 'owner' | 'operator' | 'viewer';
      zoneId: string;
      subzoneId?: string;
    }) => {
      await bindingsInventory.getByRole('button', { name: 'Assign Role Binding' }).first().click();
      const drawer = page.getByRole('dialog', { name: 'Assign Role Binding' });
      await expect(drawer).toBeVisible();
      await drawer.locator('#rb-user-id').fill(input.userId);
      await drawer.locator('#rb-scope-type').selectOption(input.scopeType);
      await drawer.locator('#rb-role').selectOption(input.role);
      await drawer.locator('#rb-zone-id').selectOption(input.zoneId);
      if (input.subzoneId) {
        await expect(
          drawer.locator(`#rb-subzone-id option[value="${input.subzoneId}"]`),
        ).toHaveCount(1);
        await drawer.locator('#rb-subzone-id').selectOption(input.subzoneId);
      }
      await drawer.getByRole('button', { name: 'Assign Binding' }).click();
      await expect(drawer).toHaveCount(0);
      await expect(bindingsInventory).toContainText(input.userId);
    };

    // 3a. zone_only(alpha-corp)
    await assignBindingViaDrawer({
      userId: userZoneOnly.id,
      scopeType: 'zone_only',
      role: 'owner',
      zoneId: alphaZone!.id,
    });

    // 3b. subzone_only(alpha-corp, payments)
    await assignBindingViaDrawer({
      userId: userSubzoneOnly.id,
      scopeType: 'subzone_only',
      role: 'owner',
      zoneId: alphaZone!.id,
      subzoneId: paymentsSubzone!.id,
    });

    // 3c. zone_cascade(alpha-corp)
    await assignBindingViaDrawer({
      userId: userZoneCascade.id,
      scopeType: 'zone_cascade',
      role: 'owner',
      zoneId: alphaZone!.id,
    });

    // 4. Provision 4 real apps across direct Zone Alpha, Subzone Payments, Subzone Analytics, and Zone Beta
    const appAlphaDirect: SeededApp = await stack.createApp({
      name: 'Alpha Direct Root',
      slug: 'alpha-direct',
      zone_id: alphaZone!.id,
      target_node_id: node.id,
      provider_id: 'nodejs',
      port: 16_010,
      primary_domain: 'root.alpha.test',
    });
    const appAlphaPayments: SeededApp = await stack.createApp({
      name: 'Alpha Payments API',
      slug: 'alpha-payments-api',
      zone_id: alphaZone!.id,
      subzone_id: paymentsSubzone!.id,
      target_node_id: node.id,
      provider_id: 'go',
      port: 16_020,
      primary_domain: 'api.payments.alpha.test',
    });
    const appAlphaAnalytics: SeededApp = await stack.createApp({
      name: 'Alpha Analytics Engine',
      slug: 'alpha-analytics-engine',
      zone_id: alphaZone!.id,
      subzone_id: analyticsSubzone!.id,
      target_node_id: node.id,
      provider_id: 'python',
      port: 16_030,
      primary_domain: 'engine.analytics.alpha.test',
    });
    const appBetaSecret: SeededApp = await stack.createApp({
      name: 'Beta Secret Vault',
      slug: 'beta-secret-vault',
      zone_id: betaZone!.id,
      target_node_id: node.id,
      provider_id: 'nodejs',
      port: 16_040,
      primary_domain: 'vault.beta.test',
    });

    // 5a. Fresh browser context: zone_only(alpha-corp) sees ONLY Alpha Direct Root & ScopeSwitcher auto-hides
    await assertAdminRoutesBlocked(
      browser,
      userZoneOnly,
      ['Alpha Direct Root'],
      [
        { name: 'Alpha Payments API', id: appAlphaPayments.id },
        { name: 'Alpha Analytics Engine', id: appAlphaAnalytics.id },
        { name: 'Beta Secret Vault', id: appBetaSecret.id },
      ],
      async (scopedPage) => {
        // ScopeSwitcher auto-hides when visibleZones.length <= 1 && visibleSubzones.length === 0
        await expect(scopedPage.locator('#scope-switcher-select')).toHaveCount(0);
      },
    );

    // 5b. Fresh browser context: subzone_only(alpha-corp, payments) sees ONLY Alpha Payments API
    await assertAdminRoutesBlocked(
      browser,
      userSubzoneOnly,
      ['Alpha Payments API'],
      [
        { name: 'Alpha Direct Root', id: appAlphaDirect.id },
        { name: 'Alpha Analytics Engine', id: appAlphaAnalytics.id },
        { name: 'Beta Secret Vault', id: appBetaSecret.id },
      ],
      async (scopedPage) => {
        // Parent Zone GET must also return fail-closed 404 for subzone_only user!
        const parentZoneStatus = await scopedPage.evaluate(async (zoneId: string) => {
          const res = await fetch(`/api/v1/zones/${encodeURIComponent(zoneId)}`, {
            credentials: 'include',
          });
          return res.status;
        }, alphaZone!.id);
        expect(parentZoneStatus).toBe(404);
      },
    );

    // 5c. Fresh browser context: zone_cascade(alpha-corp) sees all 3 Alpha Corp apps, ZERO Beta Corp leak
    await assertAdminRoutesBlocked(
      browser,
      userZoneCascade,
      ['Alpha Direct Root', 'Alpha Payments API', 'Alpha Analytics Engine'],
      [{ name: 'Beta Secret Vault', id: appBetaSecret.id }],
      async (scopedPage) => {
        // Verify ScopeSwitcher renders and lets zone_cascade narrow down to Subzone Alpha Payments
        await expect(scopedPage.locator('#scope-switcher-select')).toBeVisible();
        await scopedPage
          .locator('#scope-switcher-select')
          .selectOption(`subzone:${alphaZone!.id}:${paymentsSubzone!.id}`);
        await expect(
          scopedPage.getByRole('button', { name: 'Alpha Payments API', exact: true }),
        ).toBeVisible();
        await expect(
          scopedPage.getByRole('button', { name: 'Alpha Direct Root', exact: true }),
        ).toHaveCount(0);
      },
    );

    adminErrors.assertZeroErrors();
  });
});
