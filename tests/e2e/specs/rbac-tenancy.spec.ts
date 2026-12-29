import { test, expect, type Browser } from '@playwright/test';
import {
  LiveStack,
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

    try {
      await stack.loginInBrowser(page, user.email, user.password);

      // Sidebar must NOT expose Administration tabs to non-global_admin users
      const primaryNav = page.getByRole('navigation', { name: 'Primary' });
      await expect(primaryNav.getByRole('button', { name: 'Zones & RBAC' })).toHaveCount(0);
      await expect(primaryNav.getByRole('button', { name: 'Runtimes' })).toHaveCount(0);
      await expect(primaryNav.getByRole('button', { name: 'Nodes' })).toHaveCount(0);

      // /apps must render ONLY authorized apps in scope (zero cross-zone / cross-subzone leaks!)
      for (const appName of expectedVisibleApps) {
        await expect(page.getByRole('heading', { name: appName })).toBeVisible({
          timeout: 15_000,
        });
      }
      for (const forbidden of forbiddenApps) {
        await expect(page.getByRole('heading', { name: forbidden.name })).toHaveCount(0);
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

      // Direct navigation to /tenancy, /runtimes, and /nodes must be blocked by AdminRouteGate
      for (const adminPath of ['/tenancy', '/runtimes', '/nodes']) {
        await page.goto(`${stack.baseUrl}${adminPath}`, { waitUntil: 'domcontentloaded' });
        const alert = page.getByRole('alert');
        await expect(alert).toContainText('Administrator Access Required');
        await expect(alert).toContainText('global_admin');
      }
    } finally {
      await context.close();
    }
  }

  test('creates zones, subzones, and scoped bindings via /tenancy UI and enforces strict zero-leak isolation + AdminRouteGate', async ({
    page,
    browser,
  }) => {
    await stack.loginInBrowser(page);

    // Open /tenancy via desktop sidebar
    await page.getByRole('button', { name: 'Zones & RBAC' }).click();
    await expect(
      page.getByRole('heading', { name: 'Zones, Subzones & 4-Scope RBAC' }),
    ).toBeVisible();

    const createZoneSection = page.locator('section[aria-label="Create Zone"]');
    const zonesInventory = page.locator('section[aria-label="Zones Inventory"]');

    // 1. Create Zone Alpha and Zone Beta via /tenancy UI
    await createZoneSection.locator('#create-zone-slug').fill('alpha-corp');
    await createZoneSection.locator('#create-zone-name').fill('Alpha Corp');
    await createZoneSection.locator('#create-zone-domains').fill('alpha.test, *.alpha.test');
    await createZoneSection.locator('#create-zone-max-apps').fill('20');
    await createZoneSection.locator('#create-zone-cpu').fill('16000');
    await createZoneSection.locator('#create-zone-mem').fill('32768');
    await createZoneSection.locator('#create-zone-disk').fill('200');
    await createZoneSection.getByRole('button', { name: 'Create Zone' }).click();
    await expect(zonesInventory).toContainText('Alpha Corp');

    await createZoneSection.locator('#create-zone-slug').fill('beta-corp');
    await createZoneSection.locator('#create-zone-name').fill('Beta Corp');
    await createZoneSection.locator('#create-zone-domains').fill('beta.test, *.beta.test');
    await createZoneSection.locator('#create-zone-max-apps').fill('10');
    await createZoneSection.locator('#create-zone-cpu').fill('8000');
    await createZoneSection.locator('#create-zone-mem').fill('16384');
    await createZoneSection.locator('#create-zone-disk').fill('100');
    await createZoneSection.getByRole('button', { name: 'Create Zone' }).click();
    await expect(zonesInventory).toContainText('Beta Corp');

    // Fetch created Zone IDs from the real API
    const zonesResp = await stack.adminApi<{ items: Array<{ id: string; slug: string }> }>(
      'GET',
      '/api/v1/zones',
    );
    const alphaZone = zonesResp.items.find((z) => z.slug === 'alpha-corp');
    const betaZone = zonesResp.items.find((z) => z.slug === 'beta-corp');
    expect(alphaZone).toBeDefined();
    expect(betaZone).toBeDefined();

    // 2. Create Subzones "payments" and "analytics" under Alpha Corp via /tenancy UI
    await page.locator('#subzone-parent-filter').selectOption(alphaZone!.id);
    const createSubzoneSection = page.locator('section[aria-label="Create Subzone"]');
    const subzonesInventory = page.locator('section[aria-label="Subzones Inventory"]');

    await createSubzoneSection.locator('#create-subzone-slug').fill('payments');
    await createSubzoneSection.locator('#create-subzone-name').fill('Alpha Payments');
    await createSubzoneSection.locator('#create-subzone-domains').fill('*.payments.alpha.test');
    await createSubzoneSection.getByRole('button', { name: 'Create Subzone' }).click();
    await expect(subzonesInventory).toContainText('Alpha Payments');

    await createSubzoneSection.locator('#create-subzone-slug').fill('analytics');
    await createSubzoneSection.locator('#create-subzone-name').fill('Alpha Analytics');
    await createSubzoneSection.locator('#create-subzone-domains').fill('*.analytics.alpha.test');
    await createSubzoneSection.getByRole('button', { name: 'Create Subzone' }).click();
    await expect(subzonesInventory).toContainText('Alpha Analytics');

    const subzonesResp = await stack.adminApi<{ items: Array<{ id: string; slug: string }> }>(
      'GET',
      `/api/v1/zones/${encodeURIComponent(alphaZone!.id)}/subzones`,
    );
    const paymentsSubzone = subzonesResp.items.find((s) => s.slug === 'payments');
    const analyticsSubzone = subzonesResp.items.find((s) => s.slug === 'analytics');
    expect(paymentsSubzone).toBeDefined();
    expect(analyticsSubzone).toBeDefined();

    // 3. Assign zone_only, subzone_only, and zone_cascade bindings via /tenancy UI
    const bindingSection = page.locator('section[aria-label="Assign Role Binding"]');
    const bindingsInventory = page.locator('section[aria-label="Role Bindings Inventory"]');

    // 3a. zone_only(alpha-corp)
    await bindingSection.locator('#rb-user-id').fill(userZoneOnly.id);
    await bindingSection.locator('#rb-scope-type').selectOption('zone_only');
    await bindingSection.locator('#rb-role').selectOption('owner');
    await bindingSection.locator('#rb-zone-id').selectOption(alphaZone!.id);
    await bindingSection.getByRole('button', { name: 'Assign Binding' }).click();
    await expect(bindingsInventory).toContainText(userZoneOnly.id);

    // 3b. subzone_only(alpha-corp, payments)
    await bindingSection.locator('#rb-user-id').fill(userSubzoneOnly.id);
    await bindingSection.locator('#rb-scope-type').selectOption('subzone_only');
    await bindingSection.locator('#rb-role').selectOption('owner');
    await bindingSection.locator('#rb-zone-id').selectOption(alphaZone!.id);
    await expect(
      bindingSection.locator(`#rb-subzone-id option[value="${paymentsSubzone!.id}"]`),
    ).toHaveCount(1);
    await bindingSection.locator('#rb-subzone-id').selectOption(paymentsSubzone!.id);
    await bindingSection.getByRole('button', { name: 'Assign Binding' }).click();
    await expect(bindingsInventory).toContainText(userSubzoneOnly.id);

    // 3c. zone_cascade(alpha-corp)
    await bindingSection.locator('#rb-user-id').fill(userZoneCascade.id);
    await bindingSection.locator('#rb-scope-type').selectOption('zone_cascade');
    await bindingSection.locator('#rb-role').selectOption('owner');
    await bindingSection.locator('#rb-zone-id').selectOption(alphaZone!.id);
    await bindingSection.getByRole('button', { name: 'Assign Binding' }).click();
    await expect(bindingsInventory).toContainText(userZoneCascade.id);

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

    // 5a. Fresh browser context: zone_only(alpha-corp) sees ONLY Alpha Direct Root
    await assertAdminRoutesBlocked(
      browser,
      userZoneOnly,
      ['Alpha Direct Root'],
      [
        { name: 'Alpha Payments API', id: appAlphaPayments.id },
        { name: 'Alpha Analytics Engine', id: appAlphaAnalytics.id },
        { name: 'Beta Secret Vault', id: appBetaSecret.id },
      ],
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
        // Verify ScopeSwitcher lets zone_cascade narrow down to Subzone Alpha Payments
        await scopedPage
          .locator('#scope-switcher-select')
          .selectOption(`subzone:${alphaZone!.id}:${paymentsSubzone!.id}`);
        await expect(scopedPage.getByRole('heading', { name: 'Alpha Payments API' })).toBeVisible();
        await expect(scopedPage.getByRole('heading', { name: 'Alpha Direct Root' })).toHaveCount(0);
      },
    );
  });
});
