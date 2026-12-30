import { test, expect } from '@playwright/test';
import {
  BOOTSTRAP_ADMIN_EMAIL,
  BOOTSTRAP_ADMIN_PASSWORD,
  LiveStack,
  attachZeroErrorGuards,
  generateTOTP,
  type SeededApp,
  type SeededNode,
  type SeededZone,
} from '../helpers/live-stack';

test.describe('Dashboard Shell, Calm Theme, Command Palette, API Tokens, Audit Trail & Real 2FA TOTP', () => {
  let stack: LiveStack;
  let node: SeededNode;
  let zone: SeededZone;
  let app: SeededApp;

  test.beforeAll(async () => {
    stack = await LiveStack.start();
    node = await stack.enrollOnlineNode('node-shell-primary');
    zone = await stack.createZone({
      slug: 'shell-zone',
      name: 'Shell Corp',
      allowed_domains: ['shell.test', '*.shell.test'],
    });
    app = await stack.createApp({
      name: 'Docs Portal',
      slug: 'docs-portal',
      zone_id: zone.id,
      target_node_id: node.id,
      provider_id: 'nodejs',
      runtime_version: '22.14.0',
      port: stack.readinessPort,
      primary_domain: 'docs.shell.test',
    });
  });

  test.afterAll(async () => {
    await stack?.stop();
  });

  test('verifies Light-first -> Dark persistence, 5-item sidebar & Ctrl+K palette, /audit tokens & log trail, and full /security 2FA TOTP lifecycle', async ({
    page,
  }) => {
    // Expected 401 occurs only during intentional logout session revalidation and the 2-step 2FA login challenge;
    // all other console.error and every uncaught pageerror fail the test.
    const errors = attachZeroErrorGuards(page, {
      allowedConsoleErrorPatterns: [
        /status of 401 .*\/api\/v1\/auth\/(session|login)/,
      ],
    });

    await stack.loginInBrowser(page);
    await expect(page).toHaveURL(/\/dashboard$/);

    // --- 1. Dashboard KPI health strip & Hosted Sites ---
    await expect(page.getByRole('heading', { name: 'Your Infrastructure' })).toBeVisible();
    const healthStrip = page.locator('section[aria-label="Server Health Summary"]');
    await expect(healthStrip).toContainText('Sites Running');
    await expect(healthStrip).toContainText('CPU & RAM');
    await expect(healthStrip).toContainText('Disk Free');
    await expect(healthStrip).toContainText('System Status');
    await expect(healthStrip).toContainText(/[1-9]\d* of [1-9]\d* nodes online/);

    const siteFleet = page.locator('section[aria-label="Site Fleet"]');
    await expect(siteFleet.getByRole('button', { name: app.name, exact: true })).toBeVisible();

    // --- 2. Calm Light-first default -> Soft-Slate Dark toggle + reload persistence ---
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
    expect(await page.locator('html').evaluate((el) => el.classList.contains('dark'))).toBe(false);

    await page.getByRole('button', { name: 'Switch to dark mode' }).click();
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
    expect(await page.locator('html').evaluate((el) => el.classList.contains('dark'))).toBe(true);
    expect(
      await page.evaluate(() => window.localStorage.getItem('hosting-panel:theme')),
    ).toBe('dark');

    await page.reload({ waitUntil: 'domcontentloaded' });
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
    await expect(page.getByRole('button', { name: 'Switch to light mode' })).toBeVisible();

    // Toggle back to Light mode cleanly
    await page.getByRole('button', { name: 'Switch to light mode' }).click();
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
    expect(await page.locator('html').evaluate((el) => el.classList.contains('dark'))).toBe(false);

    // --- 3. Simplified 5-item sidebar navigation & collapsible Server group ---
    const primaryNav = page.getByRole('navigation', { name: 'Primary' });
    await expect(primaryNav.getByRole('button', { name: 'Overview', exact: true })).toBeVisible();
    await expect(primaryNav.getByRole('button', { name: 'Sites', exact: true })).toBeVisible();
    await expect(primaryNav.getByRole('button', { name: 'New Site', exact: true })).toBeVisible();
    await expect(primaryNav.getByRole('button', { name: 'Monitoring', exact: true })).toBeVisible();
    await expect(primaryNav.getByRole('button', { name: 'Activity', exact: true })).toBeVisible();

    const serverToggle = primaryNav.getByRole('button', { name: 'Server', exact: true });
    await expect(serverToggle).toHaveAttribute('aria-expanded', 'true');
    for (const label of ['Nodes', 'Runtimes', 'Services', 'Security', 'Zones & Access']) {
      await expect(primaryNav.getByRole('button', { name: label, exact: true })).toBeVisible();
    }

    // Collapse & re-expand Server group
    await serverToggle.click();
    await expect(serverToggle).toHaveAttribute('aria-expanded', 'false');
    await expect(primaryNav.getByRole('button', { name: 'Nodes', exact: true })).toHaveCount(0);
    await serverToggle.click();
    await expect(serverToggle).toHaveAttribute('aria-expanded', 'true');
    await expect(primaryNav.getByRole('button', { name: 'Nodes', exact: true })).toBeVisible();

    // Navigate via sidebar to Sites and back to Overview
    await primaryNav.getByRole('button', { name: 'Sites', exact: true }).click();
    await expect(page).toHaveURL(/\/apps$/);
    await primaryNav.getByRole('button', { name: 'Overview', exact: true }).click();
    await expect(page).toHaveURL(/\/dashboard$/);

    // --- 4. Ctrl+K Command Palette search -> navigate to /audit ---
    await page.keyboard.press('Control+k');
    const palette = page.getByRole('dialog', { name: 'Command Palette' });
    await expect(palette).toBeVisible();
    const paletteInput = palette.getByLabel('Search apps, routes, and actions');
    await paletteInput.fill('audit');
    const activityOption = palette.getByRole('option', { name: /Activity.*\/audit/i });
    await expect(activityOption).toBeVisible();
    await activityOption.click();
    await expect(palette).toHaveCount(0);
    await expect(page).toHaveURL(/\/audit$/);
    await expect(page.getByRole('heading', { name: 'Activity & API Keys' })).toBeVisible();

    // --- 5. /audit Activity page: create/revoke API token + live audit trail verification ---
    const tokenName = 'e2e-audit-ci-token';
    await page.getByRole('button', { name: 'Create API Token' }).click();
    const tokenModal = page.getByRole('dialog', { name: 'Create Personal API Token' });
    await expect(tokenModal).toBeVisible();
    await tokenModal.locator('#api-token-name').fill(tokenName);
    await tokenModal.getByRole('button', { name: 'Generate Token' }).click();
    await expect(tokenModal).toHaveCount(0);

    // Verify one-time raw bearer secret banner appears
    const rawTokenBanner = page.getByTestId('raw-token-banner');
    await expect(rawTokenBanner).toBeVisible();
    const rawSecretText = (await rawTokenBanner.locator('code').first().textContent())?.trim() ?? '';
    expect(rawSecretText.length).toBeGreaterThan(16);

    // Verify token is listed as Active in Personal API Tokens table
    const tokensSection = page.locator('section[aria-label="Personal API Tokens"]');
    const tokenRow = tokensSection.locator('tbody tr', { hasText: tokenName });
    await expect(tokenRow).toBeVisible();
    await expect(tokenRow).toContainText('Active');

    // Dismiss one-time banner
    await rawTokenBanner.getByRole('button', { name: "I've Saved It" }).click();
    await expect(rawTokenBanner).toHaveCount(0);

    // Revoke token and verify status flips to Revoked
    await tokenRow.getByRole('button', { name: `Revoke token ${tokenName}` }).click();
    await expect(tokenRow).toContainText('Revoked');

    // Switch to Audit Trail tab and verify live audit events were recorded
    await page.getByRole('tab', { name: /Audit Trail/ }).click();
    const auditSection = page.locator('section[aria-label="Audit Trail"]');
    await expect(auditSection).toBeVisible();
    await expect(auditSection.locator('tbody tr').first()).toBeVisible({ timeout: 15_000 });
    await expect(auditSection.locator('tbody')).toContainText('api_token');

    // --- 6. /security Server Security page: real 2FA TOTP setup -> verify -> logout -> 2FA login -> disable ---
    await primaryNav.getByRole('button', { name: 'Security', exact: true }).click();
    await expect(page).toHaveURL(/\/security$/);
    await expect(page.getByRole('heading', { name: 'Server Security' })).toBeVisible();
    await expect(page.getByText('Panel Two-Factor Authentication (2FA / TOTP)')).toBeVisible();
    await expect(page.getByText('Two-factor authentication is currently disabled')).toBeVisible();

    // Start 2FA enrollment
    const setupResPromise = page.waitForResponse(
      (res) =>
        res.request().method() === 'POST' &&
        new URL(res.url()).pathname === '/api/v1/auth/2fa/setup',
    );
    await page.getByRole('button', { name: 'Set Up 2FA' }).click();
    const setupRes = await setupResPromise;
    expect(setupRes.status()).toBe(200);
    const setupPayload = (await setupRes.json()) as {
      secret: string;
      otpauth_uri: string;
      recovery_codes: string[];
    };
    expect(setupPayload.secret.length).toBeGreaterThanOrEqual(16);
    expect(setupPayload.otpauth_uri).toContain('otpauth://totp/');
    expect(setupPayload.recovery_codes).toHaveLength(8);

    // Verify UI displays the Base32 secret, otpauth URI, and recovery codes
    await expect(page.getByText(setupPayload.secret, { exact: true })).toBeVisible();
    await expect(page.locator('code', { hasText: 'otpauth://totp/' })).toBeVisible();

    // Generate real RFC 6238 TOTP code & verify enrollment
    const verifyCode = generateTOTP(setupPayload.secret);
    await page.locator('#totp-verify-code').fill(verifyCode);
    await page.getByRole('button', { name: 'Verify & Enable 2FA' }).click();

    await expect(
      page.getByText('Two-factor authentication is active on your account'),
    ).toBeVisible({ timeout: 15_000 });
    await expect(page.getByText('single-use recovery codes remaining')).toBeVisible();

    // Logout -> login with email/password -> receive 2FA challenge -> complete login with totp_code
    await page.getByRole('button', { name: 'Sign Out' }).click();
    await expect(page.locator('#login-email')).toBeVisible({ timeout: 15_000 });

    await page.locator('#login-email').fill(BOOTSTRAP_ADMIN_EMAIL);
    await page.locator('#login-password').fill(BOOTSTRAP_ADMIN_PASSWORD);
    await page.getByRole('button', { name: 'Sign In' }).click();

    // LoginPage reveals the 2FA code input after the server returns the 2FA challenge
    await expect(page.locator('#login-totp')).toBeVisible({ timeout: 15_000 });
    await expect(
      page.getByText(/Two-factor authentication is enabled on this account/i),
    ).toBeVisible();

    const loginCode = generateTOTP(setupPayload.secret);
    await page.locator('#login-totp').fill(loginCode);
    await page.getByRole('button', { name: 'Verify & Sign In' }).click();
    await expect(page.getByRole('button', { name: 'Sign Out' })).toBeVisible({
      timeout: 20_000,
    });

    // Navigate back to /security and disable 2FA cleanly
    await primaryNav.getByRole('button', { name: 'Security', exact: true }).click();
    await expect(
      page.getByText('Two-factor authentication is active on your account'),
    ).toBeVisible({ timeout: 15_000 });

    await page.getByRole('button', { name: 'Disable 2FA' }).click();
    const disableModal = page.getByRole('dialog', {
      name: 'Disable Two-Factor Authentication',
    });
    await expect(disableModal).toBeVisible();
    await disableModal.locator('#disable-2fa-input').fill(generateTOTP(setupPayload.secret));
    await disableModal.getByRole('button', { name: 'Disable 2FA' }).click();
    await expect(disableModal).toHaveCount(0);

    await expect(page.getByText('Two-factor authentication is currently disabled')).toBeVisible({
      timeout: 15_000,
    });

    errors.assertZeroErrors();
  });
});
