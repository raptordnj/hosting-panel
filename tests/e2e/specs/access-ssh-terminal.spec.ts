import crypto from 'node:crypto';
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

function generateOpenSSHEd25519Key(comment = 'e2e-ed25519@hosting-panel'): {
  publicKeyLine: string;
  keyBlobB64: string;
  fingerprintSha256: string;
} {
  const { publicKey } = crypto.generateKeyPairSync('ed25519');
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  // Ed25519 SPKI DER ends with the raw 32-byte public key.
  const rawPubKey = spkiDer.subarray(spkiDer.length - 32);

  const keyTypeBuf = Buffer.from('ssh-ed25519', 'ascii');
  const typeLenBuf = Buffer.alloc(4);
  typeLenBuf.writeUInt32BE(keyTypeBuf.length, 0);
  const keyLenBuf = Buffer.alloc(4);
  keyLenBuf.writeUInt32BE(rawPubKey.length, 0);

  const wireBlob = Buffer.concat([typeLenBuf, keyTypeBuf, keyLenBuf, rawPubKey]);
  const keyBlobB64 = wireBlob.toString('base64');
  const fingerprintSha256 =
    'SHA256:' + crypto.createHash('sha256').update(wireBlob).digest('base64').replace(/=+$/, '');

  return {
    publicKeyLine: `ssh-ed25519 ${keyBlobB64} ${comment}`,
    keyBlobB64,
    fingerprintSha256,
  };
}

test.describe('SSH & FTP Access Management, FileZilla XML, Ed25519 Keys, Live Web Terminal & Global /access', () => {
  let stack: LiveStack;
  let node: SeededNode;
  let zone: SeededZone;
  let appPrimary: SeededApp;
  let appSecondary: SeededApp;
  let primaryRoot: string;
  let secondaryRoot: string;

  test.beforeAll(async () => {
    stack = await LiveStack.start();
    node = await stack.enrollOnlineNode('node-access-e2e');
    zone = await stack.createZone({
      slug: 'access-e2e-zone',
      name: 'Access E2E Corp',
      allowed_domains: ['access.test', '*.access.test'],
    });
    appPrimary = await stack.createApp({
      name: 'Primary Access Site',
      slug: 'primary-access-site',
      zone_id: zone.id,
      target_node_id: node.id,
      provider_id: 'nodejs',
      runtime_version: '22.14.0',
      port: stack.readinessPort,
      primary_domain: 'primary.access.test',
    });
    appSecondary = await stack.createApp({
      name: 'Secondary Access Site',
      slug: 'secondary-access-site',
      zone_id: zone.id,
      target_node_id: node.id,
      provider_id: 'static',
      port: stack.readinessPort,
      primary_domain: 'secondary.access.test',
    });

    // Materialize isolated app jail roots and shared/ subdir on disk for SSH keys, SFTP subpath, and PTY WorkDir.
    primaryRoot = path.join(stack.appsRoot, appPrimary.id);
    secondaryRoot = path.join(stack.appsRoot, appSecondary.id);
    fs.mkdirSync(path.join(primaryRoot, 'shared'), { recursive: true, mode: 0o750 });
    fs.mkdirSync(path.join(secondaryRoot, 'shared'), { recursive: true, mode: 0o750 });
  });

  test.afterAll(async () => {
    await stack?.stop();
  });

  test('verifies SFTP/FTPS account lifecycle, password rotation, password-less FileZilla XML, Ed25519 authorized_keys sync, live xterm.js PTY, and /access workspace', async ({
    page,
  }) => {
    const errors = attachZeroErrorGuards(page);

    await stack.loginInBrowser(page);
    await page.goto(`${stack.baseUrl}/apps/${encodeURIComponent(appPrimary.id)}?tab=access`, {
      waitUntil: 'domcontentloaded',
    });

    // --- 1. Verify SSH & FTP Tab and Segmented Sub-Navigation ---
    const subTabList = page.getByRole('tablist', { name: 'Access management sections' });
    await expect(subTabList).toBeVisible({ timeout: 20_000 });
    await expect(subTabList.getByRole('tab', { name: /SFTP \/ SSH \/ FTPS Users/ })).toBeVisible();
    await expect(subTabList.getByRole('tab', { name: /SSH Keys/ })).toBeVisible();
    await expect(subTabList.getByRole('tab', { name: /Active Sessions/ })).toBeVisible();
    await expect(subTabList.getByRole('tab', { name: /Web Terminal/ })).toBeVisible();

    // --- 2. Create SFTP + FTPS Account via Drawer ---
    const username = 'e2e_sftp_user';
    await page.getByRole('button', { name: /Create First Account|New Account/ }).first().click();

    const createDrawer = page.getByRole('dialog', { name: 'New Isolated Access Account' });
    await expect(createDrawer).toBeVisible();
    await createDrawer.locator('#access-username').fill(username);
    await createDrawer.locator('label', { hasText: 'SFTP + FTPS' }).click();
    await createDrawer.getByRole('button', { name: 'Generate Strong Password' }).click();

    const generatedPassword = await createDrawer.locator('#access-password').inputValue();
    expect(generatedPassword.length).toBeGreaterThanOrEqual(16);

    await createDrawer.locator('#access-subpath').fill('shared');
    await createDrawer.getByRole('button', { name: 'Create Account' }).click();
    await expect(createDrawer).toHaveCount(0);

    const accountRow = page.locator('tbody tr', { hasText: username });
    await expect(accountRow).toBeVisible({ timeout: 15_000 });
    await expect(accountRow).toContainText('SFTP + FTPS');
    await expect(accountRow).toContainText('/shared');
    await expect(accountRow).toContainText('Read-Write');
    await expect(accountRow).toContainText('active');

    // --- 3. Rotate Password via Modal (One-Time Reveal + strict no-store) ---
    await accountRow.getByRole('button', { name: `Rotate password for ${username}` }).click();
    const rotateModal = page.getByRole('dialog', { name: `Rotate Password — ${username}` });
    await expect(rotateModal).toBeVisible();

    const [rotateRes] = await Promise.all([
      page.waitForResponse(
        (res) =>
          res.request().method() === 'POST' &&
          res.url().includes('/access/accounts/') &&
          res.url().endsWith('/rotate-password'),
      ),
      rotateModal.getByRole('button', { name: 'Confirm Rotation' }).click(),
    ]);
    expect(rotateRes.status()).toBe(200);
    expect((rotateRes.headers()['cache-control'] ?? '').toLowerCase()).toContain('no-store');
    const rotatePayload = (await rotateRes.json()) as {
      account_id: string;
      username: string;
      password: string;
    };
    expect(rotatePayload.username).toBe(username);
    expect(rotatePayload.password.length).toBeGreaterThanOrEqual(12);
    expect(JSON.stringify(rotatePayload)).not.toContain('password_hash');

    const revealedModal = page.getByRole('dialog', { name: `New Password for ${username}` });
    await expect(revealedModal).toBeVisible();
    await expect(revealedModal).toContainText('Shown once — never stored or cached');
    await expect(revealedModal).toContainText(rotatePayload.password);
    await revealedModal.getByRole('button', { name: "Done — I've Copied It" }).click();
    await expect(revealedModal).toHaveCount(0);

    // --- 4. Download FileZilla XML & Assert Account Username/Host + ZERO <Pass> Elements ---
    const [download, fzRes] = await Promise.all([
      page.waitForEvent('download'),
      page.waitForResponse(
        (res) =>
          res.request().method() === 'GET' &&
          res.url().includes('/access/accounts/') &&
          res.url().endsWith('/filezilla'),
      ),
      accountRow.getByRole('button', { name: `Export FileZilla XML for ${username}` }).click(),
    ]);
    expect(fzRes.status()).toBe(200);
    expect((fzRes.headers()['cache-control'] ?? '').toLowerCase()).toContain('no-store');
    expect(download.suggestedFilename()).toContain(username);
    expect(download.suggestedFilename()).toMatch(/\.xml$/i);

    const downloadFilePath = await download.path();
    expect(downloadFilePath).toBeTruthy();
    const xmlContent = fs.readFileSync(downloadFilePath!, 'utf8');

    expect(xmlContent).toContain('<FileZilla3');
    expect(xmlContent).toContain(`<User>${username}</User>`);
    expect(xmlContent).toContain(`<Host>${node.name}</Host>`);
    expect(xmlContent).toContain('<RemoteDir>/shared</RemoteDir>');
    expect(xmlContent).toContain('<Logontype>2</Logontype>');
    expect(xmlContent.toLowerCase()).not.toContain('<pass');
    expect(xmlContent).not.toContain(rotatePayload.password);
    expect(xmlContent).not.toContain(generatedPassword);

    // --- 5. Add & Revoke Real Ed25519 SSH Key (Verify Real authorized_keys on Disk) ---
    const edKey = generateOpenSSHEd25519Key('e2e-workstation@hosting-panel');
    const keyLabel = 'E2E Workstation Ed25519';

    await subTabList.getByRole('tab', { name: /SSH Keys/ }).click();
    await page.getByRole('button', { name: 'Add SSH Key' }).first().click();

    const addKeyDrawer = page.getByRole('dialog', { name: 'Add SSH Public Key' });
    await expect(addKeyDrawer).toBeVisible();
    await addKeyDrawer.locator('#ssh-key-account').selectOption({ label: `${username} (SFTP + FTPS)` });
    await addKeyDrawer.locator('#ssh-key-label').fill(keyLabel);
    await addKeyDrawer.locator('#ssh-key-public').fill(edKey.publicKeyLine);
    await addKeyDrawer.getByRole('button', { name: 'Authorize Key' }).click();
    await expect(addKeyDrawer).toHaveCount(0);

    const keyRow = page.locator('tbody tr', { hasText: keyLabel });
    await expect(keyRow).toBeVisible({ timeout: 15_000 });
    await expect(keyRow).toContainText('ssh-ed25519');
    await expect(keyRow).toContainText(edKey.fingerprintSha256);

    // Verify real authorized_keys file materialized on disk inside the app jail root
    const authKeysPath = path.join(primaryRoot, '.ssh', 'authorized_keys');
    expect(fs.existsSync(authKeysPath)).toBe(true);
    expect(fs.readFileSync(authKeysPath, 'utf8')).toContain(edKey.keyBlobB64);

    // Revoke the SSH key via confirmation modal and verify disk authorized_keys updated
    await keyRow.getByRole('button', { name: `Revoke SSH key ${keyLabel}` }).click();
    const revokeModal = page.getByRole('dialog', { name: `Revoke SSH Key "${keyLabel}"?` });
    await expect(revokeModal).toBeVisible();
    await expect(revokeModal).toContainText(edKey.fingerprintSha256);
    await revokeModal.getByRole('button', { name: 'Confirm Revoke' }).click();
    await expect(revokeModal).toHaveCount(0);

    await expect(page.getByText('No SSH public keys authorized')).toBeVisible({ timeout: 15_000 });
    expect(fs.readFileSync(authKeysPath, 'utf8')).not.toContain(edKey.keyBlobB64);

    // --- 6. Open Live xterm.js Web Terminal Tab & Execute Command Over Real RFC 6455 WebSocket PTY ---
    await subTabList.getByRole('tab', { name: /Web Terminal/ }).click();
    const terminalSection = page.locator('section[aria-label="Interactive Web Terminal"]');
    await expect(terminalSection).toBeVisible({ timeout: 20_000 });
    await expect(terminalSection).toContainText('Connected', { timeout: 20_000 });

    const terminalViewport = terminalSection.getByTestId('web-terminal-viewport');
    await expect(terminalViewport.locator('.xterm-rows')).toBeVisible({ timeout: 15_000 });

    // Focus xterm and run a command whose output proves genuine PTY shell execution (never echoed verbatim)
    await terminalViewport.click();
    await page.keyboard.type("printf '%s%s\\n' E2E_TERM _LIVE_PTY_OK");
    await page.keyboard.press('Enter');
    await expect(terminalViewport).toContainText('E2E_TERM_LIVE_PTY_OK', { timeout: 15_000 });

    await page.keyboard.type('echo E2E_TERM_OK');
    await page.keyboard.press('Enter');
    await expect(terminalViewport).toContainText('E2E_TERM_OK', { timeout: 15_000 });

    // --- 7. Visit Global /access Workspace & Verify Site Switching ---
    await page.goto(`${stack.baseUrl}/access`, { waitUntil: 'domcontentloaded' });
    await expect(page.getByRole('heading', { name: 'SSH, SFTP & FTP Access' })).toBeVisible({
      timeout: 20_000,
    });

    const siteSelect = page.locator('#module-target-site');
    await expect(siteSelect).toBeVisible();

    await siteSelect.selectOption(appPrimary.id);
    await expect(page.locator('tbody tr', { hasText: username })).toBeVisible({ timeout: 15_000 });

    await siteSelect.selectOption(appSecondary.id);
    await expect(page.getByText('No SFTP, SSH, or FTPS accounts yet')).toBeVisible({
      timeout: 15_000,
    });

    errors.assertZeroErrors();
  });
});
