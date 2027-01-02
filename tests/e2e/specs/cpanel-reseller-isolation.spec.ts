import { test, expect } from '@playwright/test';
import {
  LiveStack,
  attachZeroErrorGuards,
  type SeededNode,
} from '../helpers/live-stack';

test.describe('cPanel / WHM Reseller Hierarchy, Audited SSO & Multi-Tenant Isolation', () => {
  let stack: LiveStack;
  let node: SeededNode;

  test.beforeAll(async () => {
    stack = await LiveStack.start();
    node = await stack.enrollOnlineNode('node-cpanel-primary');
  });

  test.afterAll(async () => {
    await stack?.stop();
  });

  test('Root creates Resellers -> Reseller A creates Package & User alice -> SSO into cPanel -> Addon/Subdomain/DB -> Exit SSO -> Reseller B 404 isolation -> Two-tier suspension cascade with 0 console/page errors', async ({
    page,
    browser,
  }) => {
    const rootErrors = attachZeroErrorGuards(page);

    // 1. Root Admin logs in and navigates to WHM Root -> Reseller Center
    await stack.loginInBrowser(page);
    const rootNav = page.getByRole('navigation', { name: 'Primary' });
    await rootNav.getByRole('button', { name: 'Reseller Center' }).click();
    await expect(page.getByRole('heading', { name: 'WHM Reseller Center' })).toBeVisible();

    const createResellerUI = async (input: {
      username: string;
      company: string;
      email: string;
      password: string;
    }) => {
      await page.getByRole('button', { name: 'Create Reseller' }).first().click();
      const modal = page.getByRole('dialog', { name: 'Create Reseller' });
      await expect(modal).toBeVisible();
      await modal.locator('#res-username').fill(input.username);
      await modal.locator('#res-company').fill(input.company);
      await modal.locator('#res-email').fill(input.email);
      await modal.locator('#res-password').fill(input.password);
      await modal.getByRole('button', { name: 'Create Reseller' }).click();
      await expect(modal).toHaveCount(0);
      await expect(page.locator('table')).toContainText(input.username);
    };

    await createResellerUI({
      username: 'resellera',
      company: 'Acme Hosting',
      email: 'owner@resellera.test',
      password: 'ResellerAPass!2027',
    });

    await createResellerUI({
      username: 'resellerb',
      company: 'Beta Hosting',
      email: 'owner@resellerb.test',
      password: 'ResellerBPass!2027',
    });

    // 2. Fresh browser context: Reseller A logs in, creates Package & User alice (alicebrand.com) + carol
    const resACtx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const resAPage = await resACtx.newPage();
    const resAErrors = attachZeroErrorGuards(resAPage);

    let aliceAccountId = '';
    try {
      await stack.loginInBrowser(resAPage, 'resellera', 'ResellerAPass!2027');
      const resANav = resAPage.getByRole('navigation', { name: 'Primary' });

      // Reseller sidebar must NOT expose WHM Root or Server Admin menus
      await expect(resANav.getByRole('button', { name: 'Reseller Center' })).toHaveCount(0);
      await expect(resANav.getByRole('button', { name: 'Nodes' })).toHaveCount(0);

      // Create Hosting Package via UI
      await resANav.getByRole('button', { name: 'Packages & Features' }).click();
      await expect(
        resAPage.getByRole('heading', { name: 'Packages & Feature Lists' }),
      ).toBeVisible();
      await resAPage.getByRole('button', { name: 'Create Package' }).first().click();
      const pkgModal = resAPage.getByRole('dialog', { name: 'Create Hosting Package' });
      await expect(pkgModal).toBeVisible();
      await pkgModal.locator('#res-pkg-name').fill('Starter');
      await pkgModal.getByRole('button', { name: 'Create Package' }).click();
      await expect(pkgModal).toHaveCount(0);
      await expect(resAPage.locator('main')).toContainText('Starter');

      // Navigate to Hosting Accounts and create alice (alicebrand.com) + carol (carolbrand.com)
      await resANav.getByRole('button', { name: 'Hosting Accounts' }).click();
      await expect(resAPage.getByRole('heading', { name: 'Hosting Accounts' })).toBeVisible();

      const createCustomerAccount = async (input: {
        username: string;
        domain: string;
        email: string;
        password: string;
      }) => {
        await resAPage.getByRole('button', { name: 'Create Account' }).first().click();
        const modal = resAPage.getByRole('dialog', { name: 'Create Hosting Account' });
        await expect(modal).toBeVisible();
        await modal.locator('#res-acct-user').fill(input.username);
        await modal.locator('#res-acct-domain').fill(input.domain);
        await modal.locator('#res-acct-email').fill(input.email);
        await modal.locator('#res-acct-pass').fill(input.password);
        await modal.locator('#res-acct-node').selectOption(node.id);
        await modal.getByRole('button', { name: 'Create Account' }).click();
        await expect(modal).toHaveCount(0);
        await expect(resAPage.locator('table')).toContainText(input.domain);
      };

      await createCustomerAccount({
        username: 'alice',
        domain: 'alicebrand.com',
        email: 'alice@example.com',
        password: 'AliceCPanel!2027',
      });

      await createCustomerAccount({
        username: 'carol',
        domain: 'carolbrand.com',
        email: 'carol@example.com',
        password: 'CarolCPanel!2027',
      });

      // Manually suspend carol as Reseller A so we can verify Root cascade preserves reseller hold
      const carolRow = resAPage.locator('tbody tr', { hasText: 'carolbrand.com' });
      await carolRow.getByRole('button', { name: 'Suspend' }).click();
      const suspModal = resAPage.getByRole('dialog', { name: /Suspend Account/ });
      await expect(suspModal).toBeVisible();
      await suspModal.locator('#res-suspend-reason').fill('Late invoice');
      await suspModal.getByRole('button', { name: 'Suspend Account' }).click();
      await expect(suspModal).toHaveCount(0);
      await expect(carolRow).toContainText('Suspended');

      // Fetch alice's ID for Reseller B IDOR check later
      const acctList = await stack.adminApi<{
        items: Array<{ id: string; username: string }>;
      }>('GET', '/api/v1/whm/accounts');
      aliceAccountId = acctList.items.find((a) => a.username === 'alice')?.id ?? '';
      expect(aliceAccountId).not.toBe('');

      // 3. One-click audited SSO into alice's cPanel!
      const aliceRow = resAPage.locator('tbody tr', { hasText: 'alicebrand.com' });
      await aliceRow.getByRole('button', { name: 'Log in to cPanel' }).click();

      // Verify sticky ImpersonationBanner & cPanel workspace
      const banner = resAPage.getByTestId('impersonation-banner');
      await expect(banner).toBeVisible({ timeout: 15_000 });
      await expect(banner).toContainText('alice');
      await expect(
        resAPage.getByRole('heading', { name: 'cPanel Workspace — alicebrand.com' }),
      ).toBeVisible();

      // 4. Inside alice's cPanel: Add Addon Domain + Subdomain via Domains Manager drawer
      await resAPage.getByRole('button', { name: /Domains Manager/ }).click();
      const domainsDrawer = resAPage.getByRole('dialog', { name: 'Domains Manager' });
      await expect(domainsDrawer).toBeVisible();

      // Add Addon Domain
      await domainsDrawer.locator('#dom-kind').selectOption('addon');
      await domainsDrawer.locator('#dom-name').fill('aliceshop.com');
      await domainsDrawer.getByRole('button', { name: 'Add Domain' }).click();
      await expect(domainsDrawer).toContainText('aliceshop.com');

      // Add Subdomain
      await domainsDrawer.locator('#dom-kind').selectOption('subdomain');
      await domainsDrawer.locator('#dom-name').fill('blog.alicebrand.com');
      await domainsDrawer.getByRole('button', { name: 'Add Domain' }).click();
      await expect(domainsDrawer).toContainText('blog.alicebrand.com');

      await domainsDrawer.getByRole('button', { name: /Close/i }).first().click();
      await expect(domainsDrawer).toHaveCount(0);

      // 5. Inside alice's cPanel: Create `alice_app` DB via Database Wizard drawer
      await resAPage.getByRole('button', { name: /Database Wizard/ }).click();
      const dbDrawer = resAPage.getByRole('dialog', { name: 'Database Wizard' });
      await expect(dbDrawer).toBeVisible();
      await dbDrawer.locator('#db-name').fill('app');
      await dbDrawer.getByRole('button', { name: 'Create Database' }).click();
      await expect(dbDrawer).toContainText('alice_app');
      await dbDrawer.getByRole('button', { name: /Close/i }).first().click();
      await expect(dbDrawer).toHaveCount(0);

      // 6. Exit SSO via sticky banner -> returns cleanly to Reseller Portal
      await banner.getByRole('button', { name: 'Return to Reseller Portal' }).click();
      await expect(banner).toHaveCount(0);
      await expect(resAPage).toHaveURL(/\/reseller/);

      resAErrors.assertZeroErrors();
    } finally {
      await resACtx.close();
    }

    // 7. Fresh browser context: Reseller B CANNOT see alice (UI empty + API 404 fail-closed)
    const resBCtx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const resBPage = await resBCtx.newPage();
    const resBErrors = attachZeroErrorGuards(resBPage, {
      allowedConsoleErrorPatterns: [/status of 404 .*\/api\/v1\/reseller\/accounts\//],
    });
    try {
      await stack.loginInBrowser(resBPage, 'resellerb', 'ResellerBPass!2027');
      const resBNav = resBPage.getByRole('navigation', { name: 'Primary' });
      await resBNav.getByRole('button', { name: 'Hosting Accounts' }).click();
      await expect(resBPage.getByText('No Customer Accounts Yet')).toBeVisible();
      await expect(resBPage.locator('main')).not.toContainText('alicebrand.com');

      const idorStatus = await resBPage.evaluate(async (acctId: string) => {
        const res = await fetch(`/api/v1/reseller/accounts/${encodeURIComponent(acctId)}`, {
          credentials: 'include',
        });
        return res.status;
      }, aliceAccountId);
      expect(idorStatus).toBe(404);

      resBErrors.assertZeroErrors();
    } finally {
      await resBCtx.close();
    }

    // 8. Root Admin triggers Two-Tier Suspension Cascade on resellera and verifies Unsuspend preserves carol's reseller hold
    const resARow = page.locator('tbody tr', { hasText: 'resellera' });
    await resARow.getByRole('button', { name: 'Suspend' }).click();
    const rootSuspModal = page.getByRole('dialog', { name: /Suspend Reseller/ });
    await expect(rootSuspModal).toBeVisible();
    await rootSuspModal.locator('#suspend-reason').fill('Cascade compliance test');
    await rootSuspModal.getByRole('button', { name: 'Confirm Suspend' }).click();
    await expect(rootSuspModal).toHaveCount(0);
    await expect(resARow).toContainText('Suspended');

    // Check All Accounts: both alice and carol are Suspended
    await rootNav.getByRole('button', { name: 'All Accounts' }).click();
    await expect(page.locator('tbody tr', { hasText: 'alicebrand.com' })).toContainText(
      /suspended/i,
    );
    await expect(page.locator('tbody tr', { hasText: 'carolbrand.com' })).toContainText(
      /suspended/i,
    );

    // Unsuspend resellera in Reseller Center
    await rootNav.getByRole('button', { name: 'Reseller Center' }).click();
    const resARowSuspended = page.locator('tbody tr', { hasText: 'resellera' });
    await resARowSuspended.getByRole('button', { name: 'Unsuspend' }).click();
    await expect(resARowSuspended).toContainText(/active/i);

    // Verify alice returned to Active while carol REMAINS Suspended (reseller hold preserved!)
    await rootNav.getByRole('button', { name: 'All Accounts' }).click();
    await expect(page.locator('tbody tr', { hasText: 'alicebrand.com' })).toContainText(/active/i);
    await expect(page.locator('tbody tr', { hasText: 'carolbrand.com' })).toContainText(
      /suspended/i,
    );

    rootErrors.assertZeroErrors();
  });
});
