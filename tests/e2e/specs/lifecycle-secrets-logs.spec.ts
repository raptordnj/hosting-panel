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

test.describe('App Lifecycle, 0640 Disk Secrets, Process Controls, Live SSE Logs & Metrics', () => {
  let stack: LiveStack;
  let zone: SeededZone;
  let node: SeededNode;
  let app: SeededApp;
  const initialReleaseId = 'rel-init-v1';

  test.beforeAll(async () => {
    stack = await LiveStack.start();
    node = await stack.enrollOnlineNode('node-lifecycle-primary');
    zone = await stack.createZone({
      slug: 'lifecycle-zone',
      name: 'Lifecycle Corp',
      allowed_domains: ['lifecycle.test', '*.lifecycle.test'],
    });
    app = await stack.createApp({
      name: 'Payments Gateway',
      slug: 'payments-gateway',
      zone_id: zone.id,
      target_node_id: node.id,
      provider_id: 'nodejs',
      runtime_version: '22.14.0',
      port: stack.readinessPort,
      primary_domain: 'pay.lifecycle.test',
    });

    // Run an initial real deployment so the systemd unit exists on disk for process controls & telemetry.
    const initWf = await stack.submitDeploy(app.id, {
      idempotency_key: `init-${app.id}-${initialReleaseId}`,
      release_id: initialReleaseId,
    });
    await stack.waitForWorkflowStatus(initWf.id, 'SUCCEEDED', 25_000);
    await stack.syncActiveRelease(app.id, initialReleaseId);
  });

  test.afterAll(async () => {
    await stack?.stop();
  });

  test('saves encrypted secrets with masked UI & 0640 host file, controls systemd process, and streams live SSE logs + metrics via 7-tab Site Deck', async ({
    page,
  }) => {
    const errors = attachZeroErrorGuards(page);
    const secretKey = 'STRIPE_LIVE_SECRET';
    const secretValue = 'sk_live_e2e_super_secret_0640_check';
    const unitName = `app-${app.id}-${initialReleaseId}.service`;

    await stack.seedLiveObservabilityFiles(app.id, node.id, unitName, [
      'BOOT: payments-gateway listening on localhost',
      'INFO: initial journald tail chunk ready',
    ]);

    await stack.loginInBrowser(page);
    await page.goto(`${stack.baseUrl}/apps/${encodeURIComponent(app.id)}`, {
      waitUntil: 'domcontentloaded',
    });
    await expect(page.getByRole('heading', { name: 'Payments Gateway' })).toBeVisible();

    // Verify 7-tab Site Control Deck is rendered
    const deckTabs = page.getByRole('tablist', { name: 'Site control deck tabs' });
    await expect(deckTabs.getByRole('tab')).toHaveCount(7);

    // --- 1. Exercise real Start / Stop / Restart process controls via Overview tab ---
    const processCard = page.locator('section[aria-label="Process Supervision"]');
    await expect(processCard.getByText(unitName)).toBeVisible();

    const triggerActionAndVerify = async (
      buttonLabel: 'Start' | 'Stop' | 'Restart',
      actionPath: 'start' | 'stop' | 'restart',
      expectedStatus: 'ACTIVE' | 'INACTIVE',
    ) => {
      const responsePromise = page.waitForResponse(
        (res) =>
          res.request().method() === 'POST' &&
          new URL(res.url()).pathname ===
            `/api/v1/apps/${encodeURIComponent(app.id)}/process/${actionPath}`,
      );
      await processCard.getByRole('button', { name: buttonLabel, exact: true }).click();
      const res = await responsePromise;
      expect(res.status()).toBe(200);
      const body = (await res.json()) as { status: string; unit_name: string };
      expect(body.status).toBe(expectedStatus);
      expect(body.unit_name).toBe(unitName);
    };

    await triggerActionAndVerify('Start', 'start', 'ACTIVE');
    await triggerActionAndVerify('Stop', 'stop', 'INACTIVE');
    await triggerActionAndVerify('Restart', 'restart', 'ACTIVE');
    await expect(processCard.getByRole('alert')).toHaveCount(0);

    // --- 2. Open Deployments -> Env & Secrets segmented sub-tab & save encrypted secret ---
    await deckTabs.getByRole('tab', { name: 'Deployments' }).click();
    const deploySubTabs = page.getByRole('tablist', { name: 'Deployment sections' });
    await deploySubTabs.getByRole('tab', { name: 'Env & Secrets' }).click();
    await expect(page).toHaveURL(/\?tab=secrets$/);

    const secretsCard = page.locator('section[aria-label="Encrypted Secrets"]');
    await secretsCard.getByLabel('Secret key 1').fill(secretKey);
    await secretsCard.getByLabel('Secret value 1').fill(secretValue);
    await secretsCard.getByRole('button', { name: 'Save Encrypted Secrets' }).click();

    await expect(secretsCard.getByText('Saved 1 encrypted secret(s).')).toBeVisible();
    const secretRow = secretsCard.locator('tbody tr', { hasText: secretKey });
    await expect(secretRow).toBeVisible();
    await expect(secretRow).toContainText('********');
    // Plaintext MUST NOT be leaked anywhere in the masked table before reveal!
    await expect(secretsCard.locator('tbody')).not.toContainText(secretValue);

    // Reveal decrypts via real AES-256-GCM no-store endpoint, Hide masks again
    await secretsCard.getByRole('button', { name: 'Reveal Secrets' }).click();
    await expect(secretRow).toContainText(secretValue);
    await secretsCard.getByRole('button', { name: 'Hide Secrets' }).click();
    await expect(secretRow).toContainText('********');
    await expect(secretsCard.locator('tbody')).not.toContainText(secretValue);

    // Trigger real deploy so orchestrator Stage 5 hydrates AES-256-GCM secrets and node-agent writes 0640 file on disk!
    const v2ReleaseId = 'rel-v2';
    const v2UnitName = `app-${app.id}-${v2ReleaseId}.service`;
    const deployAfterSecret = await stack.submitDeploy(app.id, {
      idempotency_key: `secret-sync-${app.id}-${v2ReleaseId}`,
      release_id: v2ReleaseId,
    });
    await stack.waitForWorkflowStatus(deployAfterSecret.id, 'SUCCEEDED', 25_000);

    const secretsFilePath = path.join(stack.secretsDir, `${app.id}.env`);
    expect(fs.existsSync(secretsFilePath)).toBe(true);
    const secretStat = fs.statSync(secretsFilePath);
    expect(secretStat.mode & 0o777).toBe(0o640);
    const diskSecrets = fs.readFileSync(secretsFilePath, 'utf8');
    expect(diskSecrets).toContain(`${secretKey}=${secretValue}`);

    // Seed log & cgroup v2 files for the newly active rel-v2 unit before opening Logs & Metrics
    await stack.seedLiveObservabilityFiles(app.id, node.id, v2UnitName, [
      'BOOT: payments-gateway rel-v2 listening on localhost',
      'INFO: initial journald tail chunk ready',
    ]);

    // --- 3. Verify legacy ?tab=logs backward-compat deep link opens Security & Logs -> Logs & Metrics ---
    await page.goto(`${stack.baseUrl}/apps/${encodeURIComponent(app.id)}?tab=logs`, {
      waitUntil: 'domcontentloaded',
    });
    await expect(deckTabs.getByRole('tab', { name: 'Security & Logs' })).toHaveAttribute(
      'aria-selected',
      'true',
    );
    await expect(
      page.getByRole('tablist', { name: 'Security and logs sections' }).getByRole('tab', {
        name: 'Logs & Metrics',
      }),
    ).toHaveAttribute('aria-selected', 'true');

    // Verify real SSE log streaming from node-agent
    const logViewer = page.locator('section[aria-label="Live Log Viewer"]');
    await expect(logViewer).toBeVisible();
    await expect(logViewer.getByText('Live SSE')).toBeVisible({ timeout: 15_000 });
    await expect(logViewer.getByRole('log')).toContainText(
      'INFO: initial journald tail chunk ready',
    );

    // Append a live line on disk and confirm it arrives in the browser over the open SSE connection!
    const liveMarker = `LIVE_SSE_EVENT_${Date.now()}`;
    stack.appendAppLogLine(app.id, v2UnitName, liveMarker);
    await expect(logViewer.getByRole('log')).toContainText(liveMarker, { timeout: 15_000 });

    // --- 4. Verify real cgroup v2 & HTTP latency telemetry render cleanly on the same sub-tab ---
    const metricsCard = page.locator('section[aria-label="Metrics & Telemetry"]');
    await expect(metricsCard).toBeVisible();
    await expect(metricsCard.getByText('Resource & HTTP Latency Metrics')).toBeVisible();
    await expect(metricsCard.getByText('128 MB / 512 MB')).toBeVisible({ timeout: 15_000 });
    await expect(metricsCard.getByText('7 PIDs')).toBeVisible();
    await expect(metricsCard.getByText('0 kills')).toBeVisible();
    await expect(metricsCard.getByRole('alert')).toHaveCount(0);

    errors.assertZeroErrors();
  });
});
