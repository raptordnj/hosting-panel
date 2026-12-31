import fs from 'node:fs';
import path from 'node:path';
import { test, expect } from '@playwright/test';
import {
  LiveStack,
  attachZeroErrorGuards,
  type SeededApp,
  type SeededNode,
  type SeededZone,
} from '../helpers/live-stack';

test.describe('Managed Databases, Encrypted Backups, Site Security, Server Firewall/Fail2Ban & Host Services', () => {
  let stack: LiveStack;
  let node: SeededNode;
  let zone: SeededZone;
  let app: SeededApp;
  let canaryPath: string;
  const canaryOriginal = 'E2E_BACKUP_CANARY_PAYLOAD_2026\n';

  test.beforeAll(async () => {
    stack = await LiveStack.start();
    node = await stack.enrollOnlineNode('node-dbss-primary');
    zone = await stack.createZone({
      slug: 'dbss-zone',
      name: 'Commerce Corp',
      allowed_domains: ['dbss.test', '*.dbss.test'],
    });
    app = await stack.createApp({
      name: 'Commerce Core',
      slug: 'commerce-core',
      zone_id: zone.id,
      target_node_id: node.id,
      provider_id: 'nodejs',
      runtime_version: '22.14.0',
      port: stack.readinessPort,
      primary_domain: 'shop.dbss.test',
    });

    // Materialize a real file inside the app root so live AES-256-GCM snapshots archive & restore real bytes.
    const sharedDir = path.join(stack.appsRoot, app.id, 'shared');
    fs.mkdirSync(sharedDir, { recursive: true, mode: 0o750 });
    canaryPath = path.join(sharedDir, 'canary.txt');
    fs.writeFileSync(canaryPath, canaryOriginal, 'utf8');
  });

  test.afterAll(async () => {
    await stack?.stop();
  });

  test('verifies Databases CRUD/rotate/dump, Backups target/policy/encrypted snapshot/restore, Site Security rules, /security firewall anti-lockout & Fail2Ban, /services 15 units & actions, and /nodes & /databases workspaces', async ({
    page,
  }) => {
    // Allow ONLY intentional 400 anti-lockout probes on /firewall (TCP 22 & 8443 deny refusal)
    // and expected 404 probes for unconfigured backup-policy / cold-start process/status.
    // Uncaught pageerrors and all other console errors strictly fail the test.
    const errors = attachZeroErrorGuards(page, {
      allowedConsoleErrorPatterns: [
        /status of 400 .*\/api\/v1\/nodes\/[^/]+\/firewall/,
        /status of 404 .*\/api\/v1\/apps\/[^/]+\/(process\/status|backup-policy)/,
      ],
    });

    await stack.loginInBrowser(page);

    // --- 1. Site Data & Automation -> Databases ---
    await page.goto(`${stack.baseUrl}/apps/${encodeURIComponent(app.id)}?tab=databases`, {
      waitUntil: 'domcontentloaded',
    });
    await expect(page.getByRole('heading', { name: app.name })).toBeVisible({ timeout: 20_000 });
    await expect(page.getByText('Managed Databases')).toBeVisible({ timeout: 15_000 });

    // Provision PostgreSQL database + user via Drawer
    await page.getByRole('button', { name: 'Provision Database' }).first().click();
    const provisionDrawer = page.getByRole('dialog', { name: 'Provision Database' });
    await expect(provisionDrawer).toBeVisible();
    await provisionDrawer.locator('#db-engine-select').selectOption('postgres');
    await provisionDrawer.locator('#db-name-input').fill('e2e_shop_db');
    await provisionDrawer.locator('#db-user-input').fill('e2e_shop_user');
    await provisionDrawer.getByRole('button', { name: 'Provision Database' }).click();
    await expect(provisionDrawer).toHaveCount(0);

    // Verify one-time credentials reveal modal
    const credsModal = page.getByRole('dialog', {
      name: 'Database Provisioned — One-Time Credentials',
    });
    await expect(credsModal).toBeVisible({ timeout: 15_000 });
    await expect(credsModal).toContainText('e2e_shop_db');
    await expect(credsModal).toContainText('e2e_shop_user');
    await credsModal.getByRole('button', { name: 'I have saved these credentials' }).click();
    await expect(credsModal).toHaveCount(0);

    // Verify database listed with masked DSN
    const dbRow = page.locator('tbody tr', { hasText: 'e2e_shop_db' });
    await expect(dbRow).toBeVisible();
    await expect(dbRow).toContainText('PostgreSQL');
    await expect(dbRow).toContainText('e2e_shop_user');
    await expect(dbRow).toContainText('********');

    // Rotate password & verify new one-time credentials modal
    await dbRow.getByRole('button', { name: 'Rotate Password' }).click();
    const rotatedModal = page.getByRole('dialog', {
      name: 'Password Rotated — One-Time Credentials',
    });
    await expect(rotatedModal).toBeVisible({ timeout: 15_000 });
    await rotatedModal.getByRole('button', { name: 'I have saved these credentials' }).click();
    await expect(rotatedModal).toHaveCount(0);

    // Run SQL Dump & verify Dump Complete output path + SHA-256
    await dbRow.getByRole('button', { name: 'Dump SQL' }).click();
    const dumpModal = page.getByRole('dialog', { name: 'Dump SQL — e2e_shop_db' });
    await expect(dumpModal).toBeVisible();
    await dumpModal.getByRole('button', { name: 'Run SQL Dump' }).click();
    await expect(dumpModal.getByText('Dump Complete')).toBeVisible({ timeout: 15_000 });
    await expect(dumpModal.getByText('SHA-256 Checksum')).toBeVisible();
    await dumpModal.getByRole('button', { name: 'Close', exact: true }).click();
    await expect(dumpModal).toHaveCount(0);

    // Drop Database with typed-name confirmation
    await dbRow.getByRole('button', { name: 'Drop' }).click();
    const dropModal = page.getByRole('dialog', { name: 'Drop Database' });
    await expect(dropModal).toBeVisible();
    await dropModal.locator('#drop-db-confirm').fill('e2e_shop_db');
    await dropModal.getByRole('button', { name: 'Drop Database' }).click();
    await expect(dropModal).toHaveCount(0);
    await expect(page.locator('tbody tr', { hasText: 'e2e_shop_db' })).toHaveCount(0);

    // --- 2. Global /backups Target Configuration (Local isolated backupsDir + masked S3 target) ---
    await page.goto(`${stack.baseUrl}/backups`, { waitUntil: 'domcontentloaded' });
    await expect(
      page.getByRole('heading', { name: 'Backup Storage Targets', exact: true }),
    ).toBeVisible({ timeout: 15_000 });

    // Create local backup target pointing at isolated stack.backupsDir
    await page.getByRole('button', { name: 'Add Target' }).first().click();
    const targetDrawer = page.getByRole('dialog', { name: 'Add Backup Storage Target' });
    await expect(targetDrawer).toBeVisible();
    await targetDrawer.locator('#target-name-input').fill('e2e-local-vault');
    await targetDrawer.locator('#target-kind-select').selectOption('local');
    await targetDrawer.locator('#target-local-path').fill(stack.backupsDir);
    await targetDrawer.getByLabel('Set as default backup storage target').check();
    await targetDrawer.getByRole('button', { name: 'Save Target' }).click();
    await expect(targetDrawer).toHaveCount(0);

    const localTargetRow = page.locator('tbody tr', { hasText: 'e2e-local-vault' });
    await expect(localTargetRow).toBeVisible();
    await expect(localTargetRow).toContainText('Default');
    await expect(localTargetRow).toContainText(stack.backupsDir);

    // Create S3 target, verify secret key never appears in DOM, then delete S3 target
    const rawS3Secret = 'e2e-s3-never-leak-secret-2026';
    await page.getByRole('button', { name: 'Add Target' }).first().click();
    const s3Drawer = page.getByRole('dialog', { name: 'Add Backup Storage Target' });
    await expect(s3Drawer).toBeVisible();
    await s3Drawer.locator('#target-name-input').fill('e2e-s3-archive');
    await s3Drawer.locator('#target-kind-select').selectOption('s3');
    await s3Drawer.locator('#target-s3-bucket').fill('hp-e2e-backups');
    await s3Drawer.locator('#target-s3-access-key').fill('AKIAE2EARCHIVEKEY');
    await s3Drawer.locator('#target-s3-secret-key').fill(rawS3Secret);
    await s3Drawer.getByRole('button', { name: 'Save Target' }).click();
    await expect(s3Drawer).toHaveCount(0);

    const s3Row = page.locator('tbody tr', { hasText: 'e2e-s3-archive' });
    await expect(s3Row).toBeVisible();
    await expect(s3Row).toContainText('s3://hp-e2e-backups');
    await expect(s3Row).not.toContainText(rawS3Secret);
    await expect(s3Row).not.toContainText('AKIAE2EARCHIVEKEY');

    await s3Row.getByRole('button', { name: 'Delete' }).click();
    const delTargetModal = page.getByRole('dialog', { name: 'Delete Backup Storage Target' });
    await expect(delTargetModal).toBeVisible();
    await delTargetModal.getByRole('button', { name: 'Delete Target' }).click();
    await expect(delTargetModal).toHaveCount(0);
    await expect(page.locator('tbody tr', { hasText: 'e2e-s3-archive' })).toHaveCount(0);

    // --- 3. Site Data & Automation -> Backups (Schedule Policy Drawer, Live Encrypted Snapshot, Restore & Delete) ---
    await page.goto(`${stack.baseUrl}/apps/${encodeURIComponent(app.id)}?tab=backups`, {
      waitUntil: 'domcontentloaded',
    });
    await expect(
      page.getByRole('heading', { name: 'Backup Snapshots', exact: true }),
    ).toBeVisible({ timeout: 15_000 });

    // Configure Schedule Policy via Drawer
    await page.getByRole('button', { name: 'Schedule Policy' }).click();
    const policyDrawer = page.getByRole('dialog', { name: 'Backup Schedule Policy' });
    await expect(policyDrawer).toBeVisible();
    await policyDrawer.locator('#backup-policy-schedule').selectOption('@daily');
    await policyDrawer.locator('#backup-policy-retention').fill('5');
    await policyDrawer.getByLabel('Include Databases').uncheck();
    await policyDrawer.getByRole('button', { name: 'Save Policy' }).click();
    await expect(policyDrawer).toHaveCount(0);

    await expect(page.getByText('Scheduled', { exact: true })).toBeVisible();
    await expect(page.getByText('@daily', { exact: true })).toBeVisible();

    // Trigger live encrypted snapshot into isolated stack.backupsDir
    const snapPromise = page.waitForResponse(
      (res) =>
        res.request().method() === 'POST' &&
        new URL(res.url()).pathname === `/api/v1/apps/${app.id}/backups`,
    );
    await page.getByRole('button', { name: 'Backup Now' }).first().click();
    const snapRes = await snapPromise;
    expect(snapRes.status()).toBe(201);
    const createdSnap = (await snapRes.json()) as {
      id: string;
      status: string;
      encrypted: boolean;
      storage_path: string;
      size_bytes: number;
    };
    expect(createdSnap.encrypted).toBe(true);
    expect(createdSnap.size_bytes).toBeGreaterThan(0);
    expect(createdSnap.storage_path.startsWith(stack.backupsDir)).toBe(true);
    expect(fs.existsSync(createdSnap.storage_path)).toBe(true);

    const snapRow = page.locator('tbody tr', { hasText: createdSnap.id });
    await expect(snapRow).toBeVisible({ timeout: 15_000 });
    await expect(snapRow).toContainText('completed');
    await expect(snapRow).toContainText('Encrypted');

    // Corrupt canary file on disk, trigger 1-Click Restore, verify original bytes restored
    fs.writeFileSync(canaryPath, 'CORRUPTED_BEFORE_E2E_RESTORE\n', 'utf8');
    await snapRow.getByRole('button', { name: 'Restore' }).click();
    const restoreModal = page.getByRole('dialog', { name: 'Confirm 1-Click Restore' });
    await expect(restoreModal).toBeVisible();
    await restoreModal.getByLabel('Restore attached databases').uncheck();
    await restoreModal.getByRole('button', { name: 'Restore Snapshot' }).click();
    await expect(restoreModal).toHaveCount(0, { timeout: 15_000 });

    expect(fs.readFileSync(canaryPath, 'utf8')).toBe(canaryOriginal);

    // Delete snapshot cleanly
    await snapRow.getByRole('button', { name: 'Delete' }).click();
    const delSnapModal = page.getByRole('dialog', { name: 'Delete Backup Snapshot' });
    await expect(delSnapModal).toBeVisible();
    await delSnapModal.getByRole('button', { name: 'Delete Snapshot' }).click();
    await expect(delSnapModal).toHaveCount(0);
    await expect(page.locator('tbody tr', { hasText: createdSnap.id })).toHaveCount(0);

    // --- 4. Site Security & Logs -> Site Security (IP Allow, IP Deny, Basic Auth) ---
    const siteTabs = page.getByRole('tablist', { name: 'Site control deck tabs' });
    await siteTabs.getByRole('tab', { name: 'Security & Logs' }).click();
    const secSubTabs = page.getByRole('tablist', { name: 'Security and logs sections' });
    await secSubTabs.getByRole('tab', { name: 'Site Security' }).click();
    await expect(
      page.getByRole('heading', { name: 'Site Access Security', exact: true }),
    ).toBeVisible({ timeout: 15_000 });

    // 4a. IP Allow rule
    await page.getByRole('button', { name: 'Add Security Rule' }).first().click();
    const ruleDrawer = page.getByRole('dialog', { name: 'Add Site Security Rule' });
    await expect(ruleDrawer).toBeVisible();
    await ruleDrawer.locator('#site-rule-kind').selectOption('ip_allow');
    await ruleDrawer.locator('#site-rule-path').fill('/admin');
    await ruleDrawer.locator('#site-rule-cidr').fill('203.0.113.10/32');
    await ruleDrawer.locator('#site-rule-label').fill('Office VPN');
    await ruleDrawer.getByRole('button', { name: 'Add Rule' }).click();
    await expect(ruleDrawer).toHaveCount(0);

    // 4b. IP Deny rule
    await page.getByRole('button', { name: 'Add Security Rule' }).first().click();
    await expect(ruleDrawer).toBeVisible();
    await ruleDrawer.locator('#site-rule-kind').selectOption('ip_deny');
    await ruleDrawer.locator('#site-rule-path').fill('/');
    await ruleDrawer.locator('#site-rule-cidr').fill('198.51.100.0/24');
    await ruleDrawer.locator('#site-rule-label').fill('Blocked Range');
    await ruleDrawer.getByRole('button', { name: 'Add Rule' }).click();
    await expect(ruleDrawer).toHaveCount(0);

    // 4c. HTTP Basic Auth rule (verify plaintext password masked)
    const basicSecret = 'BasicAuthE2ESecret!2026';
    await page.getByRole('button', { name: 'Add Security Rule' }).first().click();
    await expect(ruleDrawer).toBeVisible();
    await ruleDrawer.locator('#site-rule-kind').selectOption('basic_auth');
    await ruleDrawer.locator('#site-rule-path').fill('/private');
    await ruleDrawer.locator('#site-rule-username').fill('stageops');
    await ruleDrawer.locator('#site-rule-password').fill(basicSecret);
    await ruleDrawer.locator('#site-rule-label').fill('Staging Gate');
    await ruleDrawer.getByRole('button', { name: 'Add Rule' }).click();
    await expect(ruleDrawer).toHaveCount(0);

    await expect(page.locator('tbody tr', { hasText: '203.0.113.10/32' })).toBeVisible();
    await expect(page.locator('tbody tr', { hasText: '198.51.100.0/24' })).toBeVisible();
    const basicRow = page.locator('tbody tr', { hasText: 'stageops:********' });
    await expect(basicRow).toBeVisible();
    await expect(basicRow).not.toContainText(basicSecret);

    // Delete all 3 site security rules cleanly
    for (const marker of ['203.0.113.10/32', '198.51.100.0/24', 'stageops:********']) {
      const row = page.locator('tbody tr', { hasText: marker });
      await row.getByRole('button', { name: 'Delete' }).click();
      await expect(page.locator('tbody tr', { hasText: marker })).toHaveCount(0);
    }

    // --- 5. Admin Server -> Security (/security: Firewall CRUD, Anti-Lockout TCP 22 & 8443, Fail2Ban) ---
    const primaryNav = page.getByRole('navigation', { name: 'Primary' });
    await primaryNav.getByRole('button', { name: 'Security', exact: true }).click();
    await expect(page).toHaveURL(/\/security$/);
    await expect(page.getByRole('heading', { name: 'Server Security' })).toBeVisible();
    await expect(
      page.locator(`#security-node-selector option[value="${node.id}"]`),
    ).toHaveCount(1, { timeout: 15_000 });
    await page.locator('#security-node-selector').selectOption(node.id);
    await expect(
      page.getByRole('heading', { name: 'UFW Firewall Rules', exact: true }),
    ).toBeVisible();

    // Add valid allow rule (TCP 443)
    await page.getByRole('button', { name: 'Add Firewall Rule' }).first().click();
    const fwDrawer = page.getByRole('dialog', { name: 'Add UFW Firewall Rule' });
    await expect(fwDrawer).toBeVisible();
    await fwDrawer.locator('#fw-direction').selectOption('in');
    await fwDrawer.locator('#fw-action').selectOption('allow');
    await fwDrawer.locator('#fw-protocol').selectOption('tcp');
    await fwDrawer.locator('#fw-port-range').fill('443');
    await fwDrawer.locator('#fw-source-cidr').fill('Anywhere');
    await fwDrawer.locator('#fw-comment').fill('Public HTTPS E2E');
    await fwDrawer.getByRole('button', { name: 'Apply Rule' }).click();
    await expect(fwDrawer).toHaveCount(0);

    const httpsRuleRow = page.locator('tbody tr', { hasText: 'Public HTTPS E2E' });
    await expect(httpsRuleRow).toBeVisible();
    await expect(httpsRuleRow).toContainText('443/tcp');

    // Anti-lockout guard: inbound deny on TCP 22 and TCP 8443 MUST be rejected (400)
    for (const protectedPort of ['22', '8443']) {
      await page.getByRole('button', { name: 'Add Firewall Rule' }).first().click();
      await expect(fwDrawer).toBeVisible();
      await fwDrawer.locator('#fw-direction').selectOption('in');
      await fwDrawer.locator('#fw-action').selectOption('deny');
      await fwDrawer.locator('#fw-protocol').selectOption('tcp');
      await fwDrawer.locator('#fw-port-range').fill(protectedPort);
      await fwDrawer.locator('#fw-source-cidr').fill('Anywhere');
      await fwDrawer.locator('#fw-comment').fill(`Lockout probe ${protectedPort}`);

      const denyResPromise = page.waitForResponse(
        (res) =>
          res.request().method() === 'POST' &&
          decodeURIComponent(new URL(res.url()).pathname) === `/api/v1/nodes/${node.id}/firewall`,
      );
      await fwDrawer.getByRole('button', { name: 'Apply Rule' }).click();
      const denyRes = await denyResPromise;
      expect(denyRes.status()).toBe(400);

      // Drawer stays open on error; dismiss drawer and confirm error banner & zero deny row persisted
      await fwDrawer.getByRole('button', { name: 'Cancel' }).click();
      await expect(fwDrawer).toHaveCount(0);
      await expect(page.getByRole('alert')).toContainText(
        `anti-lockout forbids inbound deny rule covering TCP port ${protectedPort}`,
      );
      await expect(page.locator('tbody tr', { hasText: `Lockout probe ${protectedPort}` })).toHaveCount(0);
    }

    // Delete the allowed 443/tcp rule cleanly
    await httpsRuleRow.getByRole('button', { name: 'Delete' }).click();
    await expect(page.locator('tbody tr', { hasText: 'Public HTTPS E2E' })).toHaveCount(0);

    // Fail2Ban Live Jails card renders active sshd jail
    await expect(
      page.getByRole('heading', { name: 'Fail2Ban Jails (Live)', exact: true }),
    ).toBeVisible();
    await expect(page.getByText('sshd', { exact: true })).toBeVisible({ timeout: 15_000 });

    // --- 6. Admin Server -> Services (/services: 18 allowlisted services & live action) ---
    await primaryNav.getByRole('button', { name: 'Services', exact: true }).click();
    await expect(page).toHaveURL(/\/services$/);
    await expect(page.getByRole('heading', { name: 'Host Services' })).toBeVisible();
    await expect(
      page.locator(`#services-node-selector option[value="${node.id}"]`),
    ).toHaveCount(1, { timeout: 15_000 });
    await page.locator('#services-node-selector').selectOption(node.id);
    await expect(page.getByText('Allowlisted Services')).toBeVisible({ timeout: 15_000 });
    await expect(page.getByText('Allowlisted Services').locator('..')).toContainText('18');

    // Filter to nginx and trigger Reload action
    const filterInput = page.getByLabel('Filter services');
    await filterInput.fill('nginx');
    await expect(page.getByText('nginx', { exact: true }).first()).toBeVisible();
    const reloadPromise = page.waitForResponse(
      (res) =>
        res.request().method() === 'POST' &&
        decodeURIComponent(new URL(res.url()).pathname) ===
          `/api/v1/nodes/${node.id}/services/nginx/reload`,
    );
    await page.getByRole('button', { name: 'Reload nginx' }).click();
    const reloadRes = await reloadPromise;
    expect(reloadRes.status()).toBe(200);
    await filterInput.fill('');

    // --- 7. Admin Server -> Nodes (/nodes) & global /databases workspace ---
    await primaryNav.getByRole('button', { name: 'Nodes', exact: true }).click();
    await expect(page).toHaveURL(/\/nodes$/);
    await expect(page.getByRole('heading', { name: 'Nodes & Drift Reconciliation' })).toBeVisible();
    await expect(page.getByText(node.name).first()).toBeVisible({ timeout: 15_000 });

    await page.goto(`${stack.baseUrl}/databases`, { waitUntil: 'domcontentloaded' });
    await expect(page.getByRole('heading', { name: 'Databases', level: 2 })).toBeVisible({
      timeout: 15_000,
    });
    await expect(page.locator('#module-target-site')).toHaveValue(app.id);

    errors.assertZeroErrors();
  });
});
