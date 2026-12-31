import { spawn, execFileSync, type ChildProcess } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { expect, type Page } from '@playwright/test';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export const REPO_ROOT = path.resolve(__dirname, '../../..');
export const BOOTSTRAP_ADMIN_EMAIL = 'admin@hosting-panel.test';
export const BOOTSTRAP_ADMIN_PASSWORD = 'BootstrapAdminPassword!2026';
export const DEFAULT_WEBHOOK_SECRET = 'm4-e2e-hmac-secret-2026';

const CACHE_INVALIDATION_CHANNEL = 'panel:cache:invalidate:v1';
const ALERTS_STREAM = 'panel:alerts:v1';

interface BuiltBinaries {
  dir: string;
  panelServer: string;
  orchestrator: string;
  nodeAgent: string;
  telemetryService: string;
}

export interface BuiltAddonBinaries {
  dir: string;
  panelAddon: string;
  addonDockerCompose: string;
  addonAppToolkit: string;
  addonDockerApps: string;
}

export interface LiveStackOptions {
  addonsDir?: string;
  addonTrustedKeys?: string;
  addonRuntimeDir?: string;
  safeMode?: boolean;
}

let compiledBinsPromise: Promise<BuiltBinaries> | null = null;
let compiledBinsDirToCleanup: string | null = null;
let compiledAddonBinsPromise: Promise<BuiltAddonBinaries> | null = null;
let compiledAddonBinsDirToCleanup: string | null = null;
let exitCleanupRegistered = false;

function registerBinDirExitCleanup(): void {
  if (exitCleanupRegistered) return;
  exitCleanupRegistered = true;
  process.on('exit', () => {
    for (const dir of [compiledBinsDirToCleanup, compiledAddonBinsDirToCleanup]) {
      if (dir) {
        try {
          fs.rmSync(dir, { recursive: true, force: true });
        } catch {
          // best-effort exit cleanup
        }
      }
    }
  });
}

function newestMtimeMs(targetPath: string): number {
  if (!fs.existsSync(targetPath)) return 0;
  const stat = fs.statSync(targetPath);
  if (!stat.isDirectory()) return stat.mtimeMs;
  let maxMtime = stat.mtimeMs;
  for (const entry of fs.readdirSync(targetPath, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === 'dist' || entry.name === '.git') {
      continue;
    }
    const childMax = newestMtimeMs(path.join(targetPath, entry.name));
    if (childMax > maxMtime) maxMtime = childMax;
  }
  return maxMtime;
}

function ensureWebDistBuilt(): void {
  const webDir = path.join(REPO_ROOT, 'web');
  const distIndex = path.join(webDir, 'dist', 'index.html');
  const needsInstall = !fs.existsSync(path.join(webDir, 'node_modules'));

  let needsBuild = !fs.existsSync(distIndex);
  if (!needsBuild) {
    const distMtime = fs.statSync(distIndex).mtimeMs;
    const srcMtime = Math.max(
      newestMtimeMs(path.join(webDir, 'src')),
      newestMtimeMs(path.join(webDir, 'index.html')),
      newestMtimeMs(path.join(webDir, 'package.json')),
      newestMtimeMs(path.join(webDir, 'vite.config.ts')),
    );
    if (srcMtime > distMtime) {
      needsBuild = true;
    }
  }

  if (needsInstall) {
    execFileSync('pnpm', ['--dir', webDir, 'install', '--frozen-lockfile'], {
      cwd: REPO_ROOT,
      stdio: 'pipe',
      timeout: 180_000,
    });
  }
  if (needsBuild) {
    execFileSync('pnpm', ['--dir', webDir, 'build'], {
      cwd: REPO_ROOT,
      stdio: 'pipe',
      timeout: 180_000,
    });
  }
  if (!fs.existsSync(distIndex)) {
    throw new Error(`Expected built SPA bundle at ${distIndex}`);
  }
}

function execAsync(
  command: string,
  args: string[],
  opts: { cwd?: string; env?: NodeJS.ProcessEnv } = {},
): Promise<{ stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      cwd: opts.cwd,
      env: opts.env ?? process.env,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout?.on('data', (chunk: Buffer) => {
      stdout += chunk.toString('utf8');
    });
    child.stderr?.on('data', (chunk: Buffer) => {
      stderr += chunk.toString('utf8');
    });
    child.on('error', reject);
    child.on('close', (code) => {
      if (code === 0) {
        resolve({ stdout, stderr });
      } else {
        reject(
          new Error(
            `${command} ${args.join(' ')} failed (exit ${code}):\n${stderr || stdout}`,
          ),
        );
      }
    });
  });
}

export async function ensureCompiledBinaries(): Promise<BuiltBinaries> {
  if (!compiledBinsPromise) {
    compiledBinsPromise = (async () => {
      // Ensure React 19 SPA bundle is compiled BEFORE `go build ./cmd/panel-server` embeds web/dist.
      ensureWebDistBuilt();

      const binDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hp-e2e-bins-'));
      compiledBinsDirToCleanup = binDir;
      registerBinDirExitCleanup();

      const bins: BuiltBinaries = {
        dir: binDir,
        panelServer: path.join(binDir, 'panel-server'),
        orchestrator: path.join(binDir, 'orchestrator'),
        nodeAgent: path.join(binDir, 'node-agent'),
        telemetryService: path.join(binDir, 'telemetry-service'),
      };

      const targets: Array<[string, string]> = [
        ['./cmd/panel-server', bins.panelServer],
        ['./cmd/orchestrator', bins.orchestrator],
        ['./cmd/node-agent', bins.nodeAgent],
        ['./cmd/telemetry-service', bins.telemetryService],
      ];

      try {
        await Promise.all(
          targets.map(([pkg, out]) =>
            execAsync('go', ['build', '-o', out, pkg], { cwd: REPO_ROOT }),
          ),
        );
      } catch (err) {
        fs.rmSync(binDir, { recursive: true, force: true });
        compiledBinsDirToCleanup = null;
        compiledBinsPromise = null;
        throw err;
      }

      return bins;
    })();
  }
  return compiledBinsPromise;
}

export async function ensureCompiledAddonBinaries(): Promise<BuiltAddonBinaries> {
  if (!compiledAddonBinsPromise) {
    compiledAddonBinsPromise = (async () => {
      const binDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hp-e2e-addon-bins-'));
      compiledAddonBinsDirToCleanup = binDir;
      registerBinDirExitCleanup();

      const bins: BuiltAddonBinaries = {
        dir: binDir,
        panelAddon: path.join(binDir, 'panel-addon'),
        addonDockerCompose: path.join(binDir, 'addon-docker-compose'),
        addonAppToolkit: path.join(binDir, 'addon-app-toolkit'),
        addonDockerApps: path.join(binDir, 'addon-docker-apps'),
      };

      const targets: Array<[string, string]> = [
        ['./cmd/panel-addon', bins.panelAddon],
        ['./addons/docker-compose', bins.addonDockerCompose],
        ['./addons/app-toolkit', bins.addonAppToolkit],
        ['./addons/docker-apps', bins.addonDockerApps],
      ];

      try {
        await Promise.all(
          targets.map(([pkg, out]) =>
            execAsync('go', ['build', '-o', out, pkg], { cwd: REPO_ROOT }),
          ),
        );
      } catch (err) {
        fs.rmSync(binDir, { recursive: true, force: true });
        compiledAddonBinsDirToCleanup = null;
        compiledAddonBinsPromise = null;
        throw err;
      }

      return bins;
    })();
  }
  return compiledAddonBinsPromise;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function allocateFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      if (!addr || typeof addr === 'string') {
        srv.close(() => reject(new Error('Failed to allocate ephemeral TCP port')));
        return;
      }
      const { port } = addr;
      srv.close((closeErr) => {
        if (closeErr) reject(closeErr);
        else resolve(port);
      });
    });
  });
}

async function allocateManagedPort(): Promise<number> {
  for (let attempt = 0; attempt < 200; attempt += 1) {
    const candidate = 15_000 + crypto.randomInt(0, 35_000);
    const available = await new Promise<boolean>((resolve) => {
      const srv = net.createServer();
      srv.once('error', () => resolve(false));
      srv.listen(candidate, '127.0.0.1', () => {
        srv.close(() => resolve(true));
      });
    });
    if (available) return candidate;
  }
  throw new Error('Failed to allocate free TCP port in managed range [15000, 50000]');
}

interface ManagedProcess {
  name: string;
  child: ChildProcess;
  logs: string[];
  exited: boolean;
  exitCode: number | null;
  exitSignal: NodeJS.Signals | null;
  exitPromise: Promise<void>;
}

function startManagedProcess(
  name: string,
  command: string,
  args: string[],
  env?: NodeJS.ProcessEnv,
): ManagedProcess {
  const child = spawn(command, args, {
    env: env ? { ...process.env, ...env } : process.env,
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  const logs: string[] = [];
  const appendLog = (chunk: Buffer) => {
    const text = chunk.toString('utf8');
    logs.push(text);
    if (logs.length > 500) {
      logs.splice(0, logs.length - 500);
    }
  };
  child.stdout?.on('data', appendLog);
  child.stderr?.on('data', appendLog);

  const proc: ManagedProcess = {
    name,
    child,
    logs,
    exited: false,
    exitCode: null,
    exitSignal: null,
    exitPromise: Promise.resolve(),
  };

  proc.exitPromise = new Promise<void>((resolve) => {
    child.once('exit', (code, signal) => {
      proc.exited = true;
      proc.exitCode = code;
      proc.exitSignal = signal;
      resolve();
    });
    child.once('error', (err) => {
      logs.push(`spawn error: ${err.message}\n`);
      proc.exited = true;
      resolve();
    });
  });

  return proc;
}

async function stopManagedProcess(proc: ManagedProcess | null): Promise<void> {
  if (!proc || proc.exited) return;
  try {
    proc.child.kill('SIGTERM');
  } catch {
    return;
  }
  const finished = await Promise.race([
    proc.exitPromise.then(() => true),
    sleep(4000).then(() => false),
  ]);
  if (!finished && !proc.exited) {
    try {
      proc.child.kill('SIGKILL');
    } catch {
      // already gone
    }
    await Promise.race([proc.exitPromise, sleep(2000)]);
  }
}

function encodeRespCommand(args: string[]): Buffer {
  const chunks: Buffer[] = [Buffer.from(`*${args.length}\r\n`, 'utf8')];
  for (const arg of args) {
    const buf = Buffer.from(arg, 'utf8');
    chunks.push(Buffer.from(`$${buf.length}\r\n`, 'utf8'));
    chunks.push(buf);
    chunks.push(Buffer.from('\r\n', 'utf8'));
  }
  return Buffer.concat(chunks);
}

type RespValue = string | number | null | RespValue[];

function tryParseResp(
  buf: Buffer,
  offset = 0,
): { value: RespValue; nextOffset: number } | null {
  if (offset >= buf.length) return null;
  const prefix = buf[offset];
  const lineEnd = buf.indexOf('\r\n', offset);
  if (lineEnd === -1) return null;

  if (prefix === 0x2b /* '+' */) {
    return {
      value: buf.subarray(offset + 1, lineEnd).toString('utf8'),
      nextOffset: lineEnd + 2,
    };
  }
  if (prefix === 0x2d /* '-' */) {
    throw new Error(`Valkey error: ${buf.subarray(offset + 1, lineEnd).toString('utf8')}`);
  }
  if (prefix === 0x3a /* ':' */) {
    return {
      value: Number.parseInt(buf.subarray(offset + 1, lineEnd).toString('utf8'), 10),
      nextOffset: lineEnd + 2,
    };
  }
  if (prefix === 0x24 /* '$' */) {
    const len = Number.parseInt(buf.subarray(offset + 1, lineEnd).toString('utf8'), 10);
    if (len === -1) {
      return { value: null, nextOffset: lineEnd + 2 };
    }
    const bodyStart = lineEnd + 2;
    const bodyEnd = bodyStart + len;
    if (buf.length < bodyEnd + 2) return null;
    return {
      value: buf.subarray(bodyStart, bodyEnd).toString('utf8'),
      nextOffset: bodyEnd + 2,
    };
  }
  if (prefix === 0x2a /* '*' */) {
    const count = Number.parseInt(buf.subarray(offset + 1, lineEnd).toString('utf8'), 10);
    if (count === -1) {
      return { value: null, nextOffset: lineEnd + 2 };
    }
    const items: RespValue[] = [];
    let cursor = lineEnd + 2;
    for (let i = 0; i < count; i += 1) {
      const parsed = tryParseResp(buf, cursor);
      if (!parsed) return null;
      items.push(parsed.value);
      cursor = parsed.nextOffset;
    }
    return { value: items, nextOffset: cursor };
  }
  throw new Error(`Unsupported RESP prefix byte: ${prefix}`);
}

export function sendValkeyCommand(
  port: number,
  args: string[],
  timeoutMs = 5000,
): Promise<RespValue> {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host: '127.0.0.1', port });
    let buffer = Buffer.alloc(0);
    let settled = false;

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        socket.destroy();
        reject(new Error(`Valkey command ${args[0]} timed out on 127.0.0.1:${port}`));
      }
    }, timeoutMs);

    const finish = (err: Error | null, value?: RespValue) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      if (err) reject(err);
      else resolve(value as RespValue);
    };

    socket.on('error', (err) => finish(err));
    socket.on('connect', () => {
      socket.write(encodeRespCommand(args));
    });
    socket.on('data', (chunk: Buffer) => {
      buffer = Buffer.concat([buffer, chunk]);
      try {
        const parsed = tryParseResp(buffer);
        if (parsed) {
          finish(null, parsed.value);
        }
      } catch (err) {
        finish(err instanceof Error ? err : new Error(String(err)));
      }
    });
  });
}

async function waitForValkeyReady(
  label: string,
  port: number,
  expectedPolicy: string,
  proc: ManagedProcess,
): Promise<void> {
  const deadline = Date.now() + 10_000;
  let lastErr: unknown = null;
  while (Date.now() < deadline) {
    if (proc.exited) {
      throw new Error(
        `valkey-${label} exited prematurely (code=${proc.exitCode}):\n${proc.logs.join('')}`,
      );
    }
    try {
      const pong = await sendValkeyCommand(port, ['PING'], 1000);
      if (pong === 'PONG') {
        const policyResp = await sendValkeyCommand(
          port,
          ['CONFIG', 'GET', 'maxmemory-policy'],
          1000,
        );
        if (!Array.isArray(policyResp) || policyResp[1] !== expectedPolicy) {
          throw new Error(
            `valkey-${label} policy mismatch: got ${JSON.stringify(policyResp)}, expected ${expectedPolicy}`,
          );
        }
        return;
      }
    } catch (err) {
      lastErr = err;
    }
    await sleep(40);
  }
  throw new Error(
    `Timed out waiting for valkey-${label} on 127.0.0.1:${port}: ${String(lastErr)}\n${proc.logs.join('')}`,
  );
}

async function waitForHttpReady(
  url: string,
  proc: ManagedProcess,
  timeoutMs = 20_000,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  let lastErr: unknown = null;
  let lastStatus = 0;

  while (Date.now() < deadline) {
    if (proc.exited) {
      throw new Error(
        `${proc.name} exited prematurely before ${url} became ready (code=${proc.exitCode}):\n${proc.logs.join('')}`,
      );
    }
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(1500) });
      lastStatus = res.status;
      if (res.status === 200) return;
    } catch (err) {
      lastErr = err;
    }
    await sleep(50);
  }

  throw new Error(
    `Timed out waiting for ${proc.name} ready at ${url} (lastStatus=${lastStatus}, lastErr=${String(lastErr)}):\n${proc.logs.join('')}`,
  );
}

async function waitForNodeAgentSocket(
  socketPath: string,
  proc: ManagedProcess,
  timeoutMs = 15_000,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  let lastErr: unknown = null;

  while (Date.now() < deadline) {
    if (proc.exited) {
      throw new Error(
        `node-agent exited prematurely (code=${proc.exitCode}):\n${proc.logs.join('')}`,
      );
    }
    try {
      const stat = fs.statSync(socketPath);
      const mode = stat.mode & 0o777;
      if (mode !== 0o660) {
        throw new Error(
          `node-agent socket ${socketPath} has mode 0${mode.toString(8)}, expected 0660`,
        );
      }
      await new Promise<void>((resolve, reject) => {
        const sock = net.createConnection({ path: socketPath });
        sock.once('connect', () => {
          sock.end();
          resolve();
        });
        sock.once('error', (err) => {
          sock.destroy();
          reject(err);
        });
      });
      return;
    } catch (err) {
      lastErr = err;
    }
    await sleep(50);
  }

  throw new Error(
    `Timed out waiting for node-agent Unix socket ${socketPath}: ${String(lastErr)}\n${proc.logs.join('')}`,
  );
}

function hashPasswordArgon2id(password: string, fallbackHashFromDb?: () => string): string {
  const cryptoWithArgon2 = crypto as typeof crypto & {
    argon2Sync?: (
      algorithm: 'argon2id',
      options: {
        message: string;
        nonce: Buffer;
        parallelism: number;
        tagLength: number;
        memory: number;
        passes: number;
      },
    ) => Buffer;
  };

  if (typeof cryptoWithArgon2.argon2Sync === 'function') {
    const salt = crypto.randomBytes(16);
    const derived = cryptoWithArgon2.argon2Sync('argon2id', {
      message: password,
      nonce: salt,
      parallelism: 4,
      tagLength: 32,
      memory: 65_536,
      passes: 3,
    });
    const saltB64 = salt.toString('base64').replace(/=+$/, '');
    const hashB64 = derived.toString('base64').replace(/=+$/, '');
    return `$argon2id$v=19$m=65536,t=3,p=4$${saltB64}$${hashB64}`;
  }

  if (fallbackHashFromDb && password === BOOTSTRAP_ADMIN_PASSWORD) {
    return fallbackHashFromDb();
  }
  throw new Error(
    'Node crypto.argon2Sync is unavailable and password does not match BOOTSTRAP_ADMIN_PASSWORD',
  );
}

export interface ZeroErrorGuard {
  consoleErrors: string[];
  pageErrors: string[];
  assertZeroErrors: () => void;
}

export interface ZeroErrorGuardOptions {
  /**
   * Optional patterns for expected browser network error logs when a test intentionally
   * triggers 4xx responses (e.g. 401 2FA login challenge, 404 IDOR checks, 400 validation tests).
   * Uncaught JavaScript `pageerror` events are NEVER ignored.
   */
  allowedConsoleErrorPatterns?: ReadonlyArray<RegExp>;
}

/**
 * Attaches listeners to capture `console.error` and uncaught `pageerror` events on a Playwright Page.
 * Call `assertZeroErrors()` at the end of each test to guarantee zero runtime errors.
 */
export function attachZeroErrorGuards(
  page: Page,
  options?: ZeroErrorGuardOptions,
): ZeroErrorGuard {
  const consoleErrors: string[] = [];
  const pageErrors: string[] = [];
  const allowed = options?.allowedConsoleErrorPatterns ?? [];

  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      const text = msg.text();
      const locUrl = msg.location().url;
      const formatted = locUrl ? `${text} (${locUrl})` : text;
      if (allowed.some((pattern) => pattern.test(formatted) || pattern.test(text))) {
        return;
      }
      consoleErrors.push(formatted);
    }
  });

  page.on('pageerror', (err) => {
    pageErrors.push(err.stack || err.message || String(err));
  });

  return {
    consoleErrors,
    pageErrors,
    assertZeroErrors: () => {
      expect(
        consoleErrors,
        `Expected zero console.error events, got:\n${consoleErrors.join('\n')}`,
      ).toEqual([]);
      expect(
        pageErrors,
        `Expected zero uncaught pageerror events, got:\n${pageErrors.join('\n')}`,
      ).toEqual([]);
    },
  };
}

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function decodeBase32Secret(base32Secret: string): Buffer {
  const cleaned = base32Secret.toUpperCase().replace(/[\s=-]+/g, '');
  if (!cleaned) {
    throw new Error('Empty base32 TOTP secret');
  }
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];
  for (const ch of cleaned) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) {
      throw new Error(`Invalid base32 character in TOTP secret: ${ch}`);
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((value >>> bits) & 0xff);
    }
  }
  if (bytes.length === 0) {
    throw new Error('Decoded base32 TOTP secret is empty');
  }
  return Buffer.from(bytes);
}

/**
 * Computes a standard RFC 6238 6-digit HMAC-SHA1 TOTP code (30s period) from a Base32 secret.
 */
export function generateTOTP(
  base32Secret: string,
  timestampMs = Date.now(),
  periodSeconds = 30,
  digits = 6,
): string {
  const key = decodeBase32Secret(base32Secret);
  const counter = BigInt(Math.floor(timestampMs / 1000 / periodSeconds));
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(counter, 0);

  const digest = crypto.createHmac('sha1', key).update(counterBuf).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const binary =
    ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff);
  const mod = 10 ** digits;
  return String(binary % mod).padStart(digits, '0');
}

export interface ReceivedWebhook {
  method: string;
  url: string;
  headers: http.IncomingHttpHeaders;
  rawBody: Buffer;
  parsedBody: Record<string, unknown> | null;
  signature: string;
  signatureValid: boolean;
  eventId: string;
  dedupKey: string;
  receivedAt: number;
}

export interface SeededZone {
  id: string;
  slug: string;
  name: string;
  allowed_domains?: string[];
  quota: {
    max_apps: number;
    cpu_millicores: number;
    memory_mb: number;
    disk_gb: number;
  };
}

export interface SeededSubzone {
  id: string;
  zone_id: string;
  slug: string;
  name: string;
  allowed_domains?: string[];
}

export interface SeededNode {
  id: string;
  name: string;
  address: string;
  role: string;
  status: string;
}

export interface SeededApp {
  id: string;
  name: string;
  slug: string;
  zone_id: string;
  subzone_id?: string | null;
  target_node_id: string;
  provider_id: string;
  runtime_version?: string;
  port?: number;
  primary_domain?: string;
  active_release_id?: string;
}

export interface SeededUser {
  id: string;
  email: string;
  password: string;
}

export interface WorkflowRecord {
  id: string;
  kind: string;
  status: string;
  app_id?: string;
  node_id?: string;
  payload?: Record<string, unknown>;
}

export class LiveStack {
  readonly baseUrl: string;
  readonly pgDsn: string;
  readonly cachePort: number;
  readonly queuePort: number;
  readonly webhookUrl: string;
  readonly webhookSecret: string;
  readonly readinessPort: number;
  readonly demoGitRepoUrl: string;
  readonly demoGitCommitSha: string;

  readonly runDir: string;
  readonly sockDir: string;
  readonly addonRuntimeDir?: string;
  readonly pgDataDir: string;
  readonly agentSocketPath: string;
  readonly appsRoot: string;
  readonly secretsDir: string;
  readonly nginxManagedDir: string;
  readonly nginxStagingDir: string;
  readonly systemdDir: string;
  readonly lockDir: string;
  readonly cgroupRoot: string;
  readonly blobDir: string;
  readonly backupsDir: string;
  readonly dumpsDir: string;
  readonly sshConfigPath: string;
  readonly proftpdConfigPath: string;
  readonly proftpdAuthUserFile: string;
  readonly accessStateDir: string;

  readonly receivedWebhooks: ReceivedWebhook[] = [];

  private readonly procs: ManagedProcess[] = [];
  private readonly webhookServer: http.Server;
  private readonly readinessServer: http.Server;
  private readonly gitHttpServer: http.Server;
  private adminBearerToken: string | null = null;
  private stopped = false;

  private constructor(init: {
    baseUrl: string;
    pgDsn: string;
    cachePort: number;
    queuePort: number;
    webhookUrl: string;
    webhookSecret: string;
    readinessPort: number;
    demoGitRepoUrl: string;
    demoGitCommitSha: string;
    runDir: string;
    sockDir: string;
    addonRuntimeDir?: string;
    pgDataDir: string;
    agentSocketPath: string;
    appsRoot: string;
    secretsDir: string;
    nginxManagedDir: string;
    nginxStagingDir: string;
    systemdDir: string;
    lockDir: string;
    cgroupRoot: string;
    blobDir: string;
    backupsDir: string;
    dumpsDir: string;
    sshConfigPath: string;
    proftpdConfigPath: string;
    proftpdAuthUserFile: string;
    accessStateDir: string;
    webhookServer: http.Server;
    readinessServer: http.Server;
    gitHttpServer: http.Server;
    procs: ManagedProcess[];
  }) {
    this.baseUrl = init.baseUrl;
    this.pgDsn = init.pgDsn;
    this.cachePort = init.cachePort;
    this.queuePort = init.queuePort;
    this.webhookUrl = init.webhookUrl;
    this.webhookSecret = init.webhookSecret;
    this.readinessPort = init.readinessPort;
    this.demoGitRepoUrl = init.demoGitRepoUrl;
    this.demoGitCommitSha = init.demoGitCommitSha;
    this.runDir = init.runDir;
    this.sockDir = init.sockDir;
    this.addonRuntimeDir = init.addonRuntimeDir;
    this.pgDataDir = init.pgDataDir;
    this.agentSocketPath = init.agentSocketPath;
    this.appsRoot = init.appsRoot;
    this.secretsDir = init.secretsDir;
    this.nginxManagedDir = init.nginxManagedDir;
    this.nginxStagingDir = init.nginxStagingDir;
    this.systemdDir = init.systemdDir;
    this.lockDir = init.lockDir;
    this.cgroupRoot = init.cgroupRoot;
    this.blobDir = init.blobDir;
    this.backupsDir = init.backupsDir;
    this.dumpsDir = init.dumpsDir;
    this.sshConfigPath = init.sshConfigPath;
    this.proftpdConfigPath = init.proftpdConfigPath;
    this.proftpdAuthUserFile = init.proftpdAuthUserFile;
    this.accessStateDir = init.accessStateDir;
    this.webhookServer = init.webhookServer;
    this.readinessServer = init.readinessServer;
    this.gitHttpServer = init.gitHttpServer;
    this.procs = init.procs;
  }

  static async start(options?: LiveStackOptions): Promise<LiveStack> {
    const bins = await ensureCompiledBinaries();

    const runDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hp-e2e-run-'));
    // Short socket directory to stay well under Linux sun_path 108-byte limit.
    const sockDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hpe2e-'));
    const ownedAddonRuntimeDir =
      !options?.addonRuntimeDir && options?.addonsDir
        ? fs.mkdtempSync(path.join(os.tmpdir(), 'hpad-'))
        : undefined;
    const addonRuntimeDir = options?.addonRuntimeDir ?? ownedAddonRuntimeDir;

    const pgDataDir = path.join(runDir, 'pgdata');
    const pgLogFile = path.join(runDir, 'postgres.log');
    const cacheDir = path.join(runDir, 'valkey-cache');
    const queueDir = path.join(runDir, 'valkey-queue');
    const blobDir = path.join(runDir, 'blobs');
    const appsRoot = path.join(runDir, 'apps');
    const secretsDir = path.join(runDir, 'secrets');
    const nginxManagedDir = path.join(runDir, 'nginx-managed');
    const nginxStagingDir = path.join(runDir, 'nginx-staging');
    const systemdDir = path.join(runDir, 'systemd');
    const lockDir = path.join(runDir, 'locks');
    const cgroupRoot = path.join(runDir, 'cgroup');
    const backupsDir = path.join(runDir, 'backups');
    const dumpsDir = path.join(runDir, 'dumps');
    const sshDir = path.join(runDir, 'ssh');
    const proftpdDir = path.join(runDir, 'proftpd');
    const accessStateDir = path.join(runDir, 'access-state');
    const sshConfigPath = path.join(sshDir, '99-hosting-panel.conf');
    const proftpdConfigPath = path.join(proftpdDir, 'hosting-panel.conf');
    const proftpdAuthUserFile = path.join(proftpdDir, 'ftpd.passwd');
    const demoGitWorkDir = path.join(runDir, 'demo-repo-work');
    const demoGitBareDir = path.join(runDir, 'demo-repo.git');
    const agentSocketPath = path.join(sockDir, 'agent.sock');

    for (const dir of [
      cacheDir,
      queueDir,
      blobDir,
      appsRoot,
      secretsDir,
      nginxManagedDir,
      nginxStagingDir,
      systemdDir,
      lockDir,
      cgroupRoot,
      backupsDir,
      dumpsDir,
      sshDir,
      proftpdDir,
      accessStateDir,
      demoGitWorkDir,
    ]) {
      fs.mkdirSync(dir, { recursive: true, mode: 0o750 });
    }

    // Create a genuine local Git repository + bare HTTP-served mirror so Wizard Step 4 runs real `git clone http://...`.
    fs.writeFileSync(
      path.join(demoGitWorkDir, 'server.js'),
      "console.log('hosting-panel-e2e-demo-server');\n",
      'utf8',
    );
    fs.writeFileSync(
      path.join(demoGitWorkDir, 'index.html'),
      '<!doctype html><html><body><h1>Hosting Panel E2E Demo</h1></body></html>\n',
      'utf8',
    );
    execFileSync('git', ['init', '-b', 'main'], { cwd: demoGitWorkDir, stdio: 'pipe' });
    execFileSync('git', ['config', 'user.name', 'Hosting Panel E2E'], {
      cwd: demoGitWorkDir,
      stdio: 'pipe',
    });
    execFileSync('git', ['config', 'user.email', 'e2e@hosting-panel.test'], {
      cwd: demoGitWorkDir,
      stdio: 'pipe',
    });
    execFileSync('git', ['add', '.'], { cwd: demoGitWorkDir, stdio: 'pipe' });
    execFileSync('git', ['commit', '-m', 'Initial E2E release'], {
      cwd: demoGitWorkDir,
      stdio: 'pipe',
    });
    const demoGitCommitSha = execFileSync('git', ['rev-parse', 'HEAD'], {
      cwd: demoGitWorkDir,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim();
    execFileSync('git', ['clone', '--bare', demoGitWorkDir, demoGitBareDir], {
      cwd: runDir,
      stdio: 'pipe',
    });
    execFileSync('git', ['--git-dir', demoGitBareDir, 'update-server-info'], {
      cwd: runDir,
      stdio: 'pipe',
    });

    const procs: ManagedProcess[] = [];
    let pgStarted = false;
    let webhookServer: http.Server | null = null;
    let readinessServer: http.Server | null = null;
    let gitHttpServer: http.Server | null = null;

    const cleanupPartial = async () => {
      if (webhookServer) {
        await new Promise<void>((resolve) => webhookServer!.close(() => resolve()));
      }
      if (readinessServer) {
        await new Promise<void>((resolve) => readinessServer!.close(() => resolve()));
      }
      if (gitHttpServer) {
        await new Promise<void>((resolve) => gitHttpServer!.close(() => resolve()));
      }
      for (const proc of [...procs].reverse()) {
        await stopManagedProcess(proc);
      }
      if (pgStarted) {
        try {
          execFileSync('pg_ctl', ['-D', pgDataDir, '-m', 'immediate', 'stop'], {
            stdio: 'pipe',
          });
        } catch {
          // ignore cleanup errors
        }
      }
      fs.rmSync(runDir, { recursive: true, force: true });
      fs.rmSync(sockDir, { recursive: true, force: true });
      if (ownedAddonRuntimeDir) {
        fs.rmSync(ownedAddonRuntimeDir, { recursive: true, force: true });
      }
    };

    try {
      const pgPort = await allocateFreePort();
      const cachePort = await allocateFreePort();
      const queuePort = await allocateFreePort();
      const panelPort = await allocateFreePort();
      const orchPort = await allocateFreePort();
      const telemetryPort = await allocateFreePort();
      const readinessPort = await allocateManagedPort();

      // 1. Real ephemeral PostgreSQL 18
      execFileSync(
        'initdb',
        ['-D', pgDataDir, '--no-sync', '-A', 'trust', '-U', 'postgres'],
        { stdio: 'pipe', timeout: 30_000 },
      );
      execFileSync(
        'pg_ctl',
        [
          '-D',
          pgDataDir,
          '-l',
          pgLogFile,
          '-o',
          `-p ${pgPort} -h 127.0.0.1 -k ${sockDir} -F`,
          'start',
        ],
        { stdio: 'pipe', timeout: 30_000 },
      );
      pgStarted = true;
      const pgDsn = `postgres://postgres@127.0.0.1:${pgPort}/postgres?sslmode=disable`;

      // 2. Real isolated Cache Valkey (allkeys-lru, persistence off)
      const cacheValkey = startManagedProcess('valkey-cache', 'valkey-server', [
        '--bind',
        '127.0.0.1',
        '--port',
        String(cachePort),
        '--maxmemory-policy',
        'allkeys-lru',
        '--save',
        '',
        '--appendonly',
        'no',
        '--dir',
        cacheDir,
        '--loglevel',
        'warning',
      ]);
      procs.push(cacheValkey);
      await waitForValkeyReady('cache', cachePort, 'allkeys-lru', cacheValkey);

      // 3. Real isolated Queue Valkey (noeviction, AOF enabled)
      const queueValkey = startManagedProcess('valkey-queue', 'valkey-server', [
        '--bind',
        '127.0.0.1',
        '--port',
        String(queuePort),
        '--maxmemory-policy',
        'noeviction',
        '--appendonly',
        'yes',
        '--dir',
        queueDir,
        '--loglevel',
        'warning',
      ]);
      procs.push(queueValkey);
      await waitForValkeyReady('queue', queuePort, 'noeviction', queueValkey);

      // 4. Real local HTTP readiness responder for node-agent Stage 7 HTTP probes
      readinessServer = http.createServer((_req, res) => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ status: 'ready' }));
      });
      await new Promise<void>((resolve, reject) => {
        readinessServer!.once('error', reject);
        readinessServer!.listen(readinessPort, '127.0.0.1', () => resolve());
      });

      // 4b. Real local static HTTP server exposing the bare Git mirror (dumb HTTP protocol)
      gitHttpServer = http.createServer((req, res) => {
        const reqPath = decodeURIComponent((req.url ?? '/').split('?')[0]);
        const prefix = '/demo-repo.git/';
        if (!reqPath.startsWith(prefix)) {
          res.writeHead(404);
          res.end('not found');
          return;
        }
        const rel = reqPath.slice(prefix.length);
        const target = path.resolve(demoGitBareDir, rel);
        if (!target.startsWith(demoGitBareDir + path.sep)) {
          res.writeHead(400);
          res.end('invalid path');
          return;
        }
        if (!fs.existsSync(target) || fs.statSync(target).isDirectory()) {
          res.writeHead(404);
          res.end('not found');
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
        fs.createReadStream(target).pipe(res);
      });
      await new Promise<void>((resolve, reject) => {
        gitHttpServer!.once('error', reject);
        gitHttpServer!.listen(0, '127.0.0.1', () => resolve());
      });
      const gitAddr = gitHttpServer.address();
      if (!gitAddr || typeof gitAddr === 'string') {
        throw new Error('Failed to bind local Git HTTP server');
      }
      const demoGitRepoUrl = `http://127.0.0.1:${gitAddr.port}/demo-repo.git`;

      // 5. Real local HMAC-SHA256 webhook receiver HTTP server
      const webhookSecret = DEFAULT_WEBHOOK_SECRET;
      const capturedWebhooks: ReceivedWebhook[] = [];
      webhookServer = http.createServer((req, res) => {
        const chunks: Buffer[] = [];
        req.on('data', (chunk: Buffer) => chunks.push(chunk));
        req.on('end', () => {
          const rawBody = Buffer.concat(chunks);
          const sigHeader = String(req.headers['x-telemetry-signature'] ?? '');
          const expectedHex = crypto
            .createHmac('sha256', webhookSecret)
            .update(rawBody)
            .digest('hex');
          const expectedSig = `sha256=${expectedHex}`;
          const sigBuf = Buffer.from(sigHeader, 'utf8');
          const expBuf = Buffer.from(expectedSig, 'utf8');
          const signatureValid =
            sigBuf.length === expBuf.length && crypto.timingSafeEqual(sigBuf, expBuf);

          let parsedBody: Record<string, unknown> | null = null;
          try {
            parsedBody = JSON.parse(rawBody.toString('utf8')) as Record<string, unknown>;
          } catch {
            parsedBody = null;
          }

          capturedWebhooks.push({
            method: req.method ?? '',
            url: req.url ?? '',
            headers: req.headers,
            rawBody,
            parsedBody,
            signature: sigHeader,
            signatureValid,
            eventId: String(req.headers['x-telemetry-event-id'] ?? ''),
            dedupKey: String(req.headers['x-telemetry-dedup-key'] ?? ''),
            receivedAt: Date.now(),
          });

          if (!signatureValid) {
            res.writeHead(401, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: 'invalid hmac signature' }));
            return;
          }
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: true }));
        });
      });
      await new Promise<void>((resolve, reject) => {
        webhookServer!.once('error', reject);
        webhookServer!.listen(0, '127.0.0.1', () => resolve());
      });
      const whAddr = webhookServer.address();
      if (!whAddr || typeof whAddr === 'string') {
        throw new Error('Failed to bind local HMAC webhook receiver');
      }
      const webhookUrl = `http://127.0.0.1:${whAddr.port}/alerts/webhook`;

      // 6. Real compiled node-agent listening on 0660 Unix domain socket (strictly isolated temp paths)
      const nodeAgentProc = startManagedProcess('node-agent', bins.nodeAgent, [
        `--unix-socket=${agentSocketPath}`,
        '--socket-mode=0660',
        '--dry-run-os=true',
        `--apps-root=${appsRoot}`,
        `--secrets-dir=${secretsDir}`,
        `--nginx-managed-dir=${nginxManagedDir}`,
        `--nginx-staging-dir=${nginxStagingDir}`,
        `--systemd-dir=${systemdDir}`,
        `--lock-dir=${lockDir}`,
        `--cgroup-root=${cgroupRoot}`,
        `--ssh-config-path=${sshConfigPath}`,
        `--proftpd-config-path=${proftpdConfigPath}`,
        `--proftpd-auth-user-file=${proftpdAuthUserFile}`,
        `--access-state-dir=${accessStateDir}`,
        `--backups-dir=${backupsDir}`,
        `--dumps-dir=${dumpsDir}`,
      ]);
      procs.push(nodeAgentProc);
      await waitForNodeAgentSocket(agentSocketPath, nodeAgentProc);

      // 7. Real compiled panel-server serving both /api/v1/* and the embedded React 19 SPA
      const masterKekB64 = crypto.randomBytes(32).toString('base64');
      const cacheUrl = `redis://127.0.0.1:${cachePort}/0`;
      const queueUrl = `redis://127.0.0.1:${queuePort}/0`;
      const panelAddr = `127.0.0.1:${panelPort}`;
      const baseUrl = `http://${panelAddr}`;

      const panelEnv: NodeJS.ProcessEnv = {
        PANEL_LISTEN_ADDR: panelAddr,
        DATABASE_URL: pgDsn,
        CACHE_REDIS_URL: cacheUrl,
        QUEUE_REDIS_URL: queueUrl,
        MASTER_KEK: masterKekB64,
        BLOB_STORE_DIR: blobDir,
        AGENT_SOCKET_PATH: agentSocketPath,
        SESSION_COOKIE_SECURE: 'false',
        BOOTSTRAP_ADMIN_EMAIL: BOOTSTRAP_ADMIN_EMAIL,
        BOOTSTRAP_ADMIN_PASSWORD: BOOTSTRAP_ADMIN_PASSWORD,
      };
      if (options?.addonsDir) {
        panelEnv.PANEL_ADDONS_DIR = options.addonsDir;
      }
      if (options?.addonTrustedKeys) {
        panelEnv.PANEL_ADDON_TRUSTED_KEYS = options.addonTrustedKeys;
      }
      if (addonRuntimeDir) {
        panelEnv.PANEL_ADDON_RUNTIME_DIR = addonRuntimeDir;
      }
      if (options?.safeMode) {
        panelEnv.PANEL_SAFE_MODE = 'true';
      }

      const panelProc = startManagedProcess('panel-server', bins.panelServer, [], panelEnv);
      procs.push(panelProc);
      await waitForHttpReady(`${baseUrl}/readyz`, panelProc, 20_000);

      // Verify embedded React 19 SPA is genuinely served (not 503 missing-bundle placeholder).
      const spaRes = await fetch(`${baseUrl}/`);
      if (spaRes.status !== 200) {
        throw new Error(
          `panel-server SPA check failed: GET / returned HTTP ${spaRes.status}`,
        );
      }

      // 8. Real compiled orchestrator daemon
      const orchAddr = `127.0.0.1:${orchPort}`;
      const orchProc = startManagedProcess(
        'orchestrator',
        bins.orchestrator,
        [
          `--database-url=${pgDsn}`,
          `--cache-redis-url=${cacheUrl}`,
          `--queue-redis-url=${queueUrl}`,
          `--blob-dir=${blobDir}`,
          '--instance-id=orch-e2e-1',
          `--health-addr=${orchAddr}`,
          `--agent-socket-path=${agentSocketPath}`,
          '--lease-ttl=2s',
          '--lock-ttl=2s',
          '--heartbeat-interval=300ms',
          '--sweep-interval=150ms',
          '--claim-min-idle=500ms',
        ],
        { MASTER_KEK: masterKekB64 },
      );
      procs.push(orchProc);
      await waitForHttpReady(`http://${orchAddr}/readyz`, orchProc, 20_000);

      // 9. Real compiled telemetry-service daemon pointing at the real local HMAC webhook receiver
      const telemetryAddr = `127.0.0.1:${telemetryPort}`;
      const telemetryProc = startManagedProcess('telemetry-service', bins.telemetryService, [
        `--queue-redis-url=${queueUrl}`,
        `--database-url=${pgDsn}`,
        `--webhook-url=${webhookUrl}`,
        `--webhook-secret=${webhookSecret}`,
        '--consumer-id=telemetry-e2e-1',
        `--health-addr=${telemetryAddr}`,
      ]);
      procs.push(telemetryProc);
      await waitForHttpReady(`http://${telemetryAddr}/readyz`, telemetryProc, 20_000);

      const stack = new LiveStack({
        baseUrl,
        pgDsn,
        cachePort,
        queuePort,
        webhookUrl,
        webhookSecret,
        readinessPort,
        demoGitRepoUrl,
        demoGitCommitSha,
        runDir,
        sockDir,
        addonRuntimeDir: ownedAddonRuntimeDir,
        pgDataDir,
        agentSocketPath,
        appsRoot,
        secretsDir,
        nginxManagedDir,
        nginxStagingDir,
        systemdDir,
        lockDir,
        cgroupRoot,
        blobDir,
        backupsDir,
        dumpsDir,
        sshConfigPath,
        proftpdConfigPath,
        proftpdAuthUserFile,
        accessStateDir,
        webhookServer,
        readinessServer,
        gitHttpServer,
        procs,
      });
      stack.receivedWebhooks.push(...capturedWebhooks);
      // Keep the same backing array reference so future incoming webhooks appear directly on stack.receivedWebhooks.
      Object.defineProperty(stack, 'receivedWebhooks', {
        value: capturedWebhooks,
        writable: false,
      });

      return stack;
    } catch (err) {
      await cleanupPartial();
      throw err;
    }
  }

  async stop(): Promise<void> {
    if (this.stopped) return;
    this.stopped = true;

    await Promise.all([
      new Promise<void>((resolve) => this.webhookServer.close(() => resolve())),
      new Promise<void>((resolve) => this.readinessServer.close(() => resolve())),
      new Promise<void>((resolve) => this.gitHttpServer.close(() => resolve())),
    ]);

    for (const proc of [...this.procs].reverse()) {
      await stopManagedProcess(proc);
    }

    try {
      execFileSync('pg_ctl', ['-D', this.pgDataDir, '-m', 'immediate', 'stop'], {
        stdio: 'pipe',
        timeout: 10_000,
      });
    } catch {
      // ignore if already stopped
    }

    fs.rmSync(this.runDir, { recursive: true, force: true });
    fs.rmSync(this.sockDir, { recursive: true, force: true });
    if (this.addonRuntimeDir) {
      fs.rmSync(this.addonRuntimeDir, { recursive: true, force: true });
    }
  }

  dumpLogs(): string {
    return this.procs
      .map((p) => `=== ${p.name} ===\n${p.logs.join('')}`)
      .join('\n');
  }

  runPsql(sql: string, vars: Record<string, string> = {}): string {
    const args = ['--no-psqlrc', '-X', '-q', '-t', '-A', '-v', 'ON_ERROR_STOP=1'];
    for (const [k, v] of Object.entries(vars)) {
      args.push('-v', `${k}=${v}`);
    }
    args.push(this.pgDsn);
    return execFileSync('psql', args, {
      input: sql,
      encoding: 'utf8',
      stdio: ['pipe', 'pipe', 'pipe'],
      timeout: 15_000,
    }).trim();
  }

  /**
   * Explicitly evicts cache keys & tags from both L2 Cache Valkey and panel-server L1
   * via Valkey Pub/Sub (`panel:cache:invalidate:v1`), complying with Global High-RPS Cache Policy §4
   * whenever direct SQL helpers mutate persisted state.
   */
  async evictCache(keys: string[], tags: string[] = []): Promise<void> {
    const unlinkTargets = [...keys, ...tags.map((t) => `tag:${t}`)];
    if (unlinkTargets.length > 0) {
      await sendValkeyCommand(this.cachePort, ['UNLINK', ...unlinkTargets]);
    }
    const payload = JSON.stringify({
      instance_id: 'e2e-harness',
      keys,
      tags,
    });
    await sendValkeyCommand(this.cachePort, [
      'PUBLISH',
      CACHE_INVALIDATION_CHANNEL,
      payload,
    ]);
    // Brief yield for panel-server Pub/Sub goroutine to drop L1 entries.
    await sleep(60);
  }

  async getAdminBearerToken(): Promise<string> {
    if (this.adminBearerToken) return this.adminBearerToken;

    const loginRes = await fetch(`${this.baseUrl}/api/v1/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: BOOTSTRAP_ADMIN_EMAIL,
        password: BOOTSTRAP_ADMIN_PASSWORD,
      }),
    });
    if (!loginRes.ok) {
      throw new Error(
        `Bootstrap admin login failed: HTTP ${loginRes.status} ${await loginRes.text()}`,
      );
    }

    const setCookieHeader = loginRes.headers.get('set-cookie') ?? '';
    const sessionPair = setCookieHeader.split(';')[0]?.trim();
    const loginBody = (await loginRes.json()) as { csrf_token?: string };
    if (!sessionPair || !loginBody.csrf_token) {
      throw new Error('Bootstrap admin login did not return session cookie and CSRF token');
    }

    const tokenRes = await fetch(`${this.baseUrl}/api/v1/auth/tokens`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: sessionPair,
        'X-CSRF-Token': loginBody.csrf_token,
      },
      body: JSON.stringify({
        name: 'e2e-harness-admin-token',
        scopes: ['*'],
      }),
    });
    if (tokenRes.status !== 201) {
      throw new Error(
        `Mint admin API token failed: HTTP ${tokenRes.status} ${await tokenRes.text()}`,
      );
    }
    const tokenBody = (await tokenRes.json()) as { raw_token: string };
    this.adminBearerToken = tokenBody.raw_token;
    return this.adminBearerToken;
  }

  async adminApi<T>(
    method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE',
    apiPath: string,
    body?: unknown,
  ): Promise<T> {
    const token = await this.getAdminBearerToken();
    const res = await fetch(`${this.baseUrl}${apiPath}`, {
      method,
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: 'application/json',
        ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      },
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });

    const text = await res.text();
    if (!res.ok) {
      throw new Error(`${method} ${apiPath} failed (HTTP ${res.status}): ${text}`);
    }
    if (!text) return undefined as T;
    return JSON.parse(text) as T;
  }

  async loginInBrowser(
    page: Page,
    email = BOOTSTRAP_ADMIN_EMAIL,
    password = BOOTSTRAP_ADMIN_PASSWORD,
  ): Promise<void> {
    await page.goto(`${this.baseUrl}/login`, { waitUntil: 'domcontentloaded' });
    await page.locator('#login-email').fill(email);
    await page.locator('#login-password').fill(password);
    await page.getByRole('button', { name: 'Sign In' }).click();
    await expect(page.getByRole('button', { name: 'Sign Out' })).toBeVisible({
      timeout: 20_000,
    });
  }

  async enrollOnlineNode(name = 'node-e2e-primary'): Promise<SeededNode> {
    const bundle = await this.adminApi<{ node: SeededNode }>('POST', '/api/v1/nodes', {
      name,
      address: `unix://${this.agentSocketPath}`,
      role: 'both',
    });

    await this.adminApi('POST', `/api/v1/nodes/${encodeURIComponent(bundle.node.id)}/heartbeat`, {
      status: 'online',
      os_info: {
        hostname: name,
        os_id: 'ubuntu',
        os_version_id: '24.04',
        os_pretty_name: 'Ubuntu 24.04 LTS',
        arch: 'amd64',
        cgroup_version: 2,
      },
    });

    return { ...bundle.node, status: 'online' };
  }

  async seedInstalledRuntimes(
    nodeId: string,
    runtimes: Array<{ providerId: string; version: string; binaryPath: string }>,
  ): Promise<void> {
    for (const rt of runtimes) {
      const id = `rti:${nodeId}:${rt.providerId}:${rt.version}`;
      const meta = JSON.stringify({
        binary_path: rt.binaryPath,
        install_dir: path.dirname(rt.binaryPath),
        is_default: true,
      });
      this.runPsql(
        `
        INSERT INTO runtimes_installed (
          id, node_id, provider_id, version, install_path, status, metadata_json, installed_at, updated_at
        ) VALUES (
          :'id', :'node_id', :'provider_id', :'version', :'install_path', 'installed', :'meta'::jsonb, NOW(), NOW()
        )
        ON CONFLICT (node_id, provider_id, version) DO UPDATE SET
          install_path = EXCLUDED.install_path,
          status = 'installed',
          metadata_json = EXCLUDED.metadata_json,
          updated_at = NOW();
        `,
        {
          id,
          node_id: nodeId,
          provider_id: rt.providerId,
          version: rt.version,
          install_path: path.dirname(rt.binaryPath),
          meta,
        },
      );
    }
    await this.evictCache(
      [`runtimes:installed:v1:node:${nodeId}`],
      [`runtimes:node:${nodeId}`],
    );
  }

  async createZone(req: {
    slug: string;
    name: string;
    allowed_domains?: string[];
    quota?: { max_apps: number; cpu_millicores: number; memory_mb: number; disk_gb: number };
  }): Promise<SeededZone> {
    return this.adminApi<SeededZone>('POST', '/api/v1/zones', {
      slug: req.slug,
      name: req.name,
      status: 'active',
      allowed_domains: req.allowed_domains ?? ['acme.test', '*.acme.test'],
      quota: req.quota ?? {
        max_apps: 20,
        cpu_millicores: 16_000,
        memory_mb: 32_768,
        disk_gb: 200,
      },
    });
  }

  async createSubzone(
    zoneId: string,
    req: {
      slug: string;
      name: string;
      allowed_domains?: string[];
      quota?: { max_apps: number; cpu_millicores: number; memory_mb: number; disk_gb: number };
    },
  ): Promise<SeededSubzone> {
    return this.adminApi<SeededSubzone>(
      'POST',
      `/api/v1/zones/${encodeURIComponent(zoneId)}/subzones`,
      {
        slug: req.slug,
        name: req.name,
        status: 'active',
        allowed_domains: req.allowed_domains,
        quota: req.quota ?? {
          max_apps: 5,
          cpu_millicores: 4000,
          memory_mb: 8192,
          disk_gb: 50,
        },
      },
    );
  }

  async createApp(req: {
    name: string;
    slug: string;
    zone_id: string;
    subzone_id?: string;
    target_node_id: string;
    provider_id: string;
    runtime_version?: string;
    port?: number;
    primary_domain?: string;
  }): Promise<SeededApp> {
    return this.adminApi<SeededApp>('POST', '/api/v1/apps', {
      name: req.name,
      slug: req.slug,
      zone_id: req.zone_id,
      subzone_id: req.subzone_id,
      target_node_id: req.target_node_id,
      provider_id: req.provider_id,
      runtime_version: req.runtime_version ?? '22.14.0',
      port: req.port ?? this.readinessPort,
      primary_domain: req.primary_domain,
      resources: {
        cpu_millicores: 500,
        memory_mb: 512,
        disk_gb: 5,
        tasks_max: 128,
      },
    });
  }

  createUser(email: string, password: string, displayName = email): SeededUser {
    const id = crypto.randomUUID();
    const passwordHash = hashPasswordArgon2id(password, () =>
      this.runPsql(
        `SELECT password_hash FROM identity_users WHERE email = :'email' LIMIT 1;`,
        { email: BOOTSTRAP_ADMIN_EMAIL },
      ),
    );
    this.runPsql(
      `
      INSERT INTO identity_users (id, email, password_hash, display_name, status, created_at, updated_at)
      VALUES (:'id', :'email', :'password_hash', :'display_name', 'active', NOW(), NOW());
      `,
      {
        id,
        email: email.toLowerCase(),
        password_hash: passwordHash,
        display_name: displayName,
      },
    );
    return { id, email: email.toLowerCase(), password };
  }

  async submitDeploy(
    appId: string,
    req: {
      idempotency_key: string;
      release_id?: string;
      skip_build?: boolean;
      exec_start?: string[];
      readiness_probe?: {
        probe_type: 'http' | 'tcp' | 'command';
        host?: string;
        port?: number;
        path?: string;
        expected_status_code?: number;
        timeout_ms?: number;
      };
    },
  ): Promise<WorkflowRecord> {
    return this.adminApi<WorkflowRecord>(
      'POST',
      `/api/v1/apps/${encodeURIComponent(appId)}/deploy`,
      {
        idempotency_key: req.idempotency_key,
        release_id: req.release_id,
        skip_build: req.skip_build ?? true,
        exec_start: req.exec_start ?? ['/usr/bin/env', 'node', 'server.js'],
        readiness_probe: req.readiness_probe ?? {
          probe_type: 'http',
          host: '127.0.0.1',
          port: this.readinessPort,
          path: '/healthz',
          expected_status_code: 200,
          timeout_ms: 2000,
        },
      },
    );
  }

  async waitForWorkflowStatus(
    workflowId: string,
    expectedStatus: string,
    timeoutMs = 25_000,
  ): Promise<WorkflowRecord> {
    const deadline = Date.now() + timeoutMs;
    let latest: WorkflowRecord | null = null;
    while (Date.now() < deadline) {
      latest = await this.adminApi<WorkflowRecord>(
        'GET',
        `/api/v1/workflows/${encodeURIComponent(workflowId)}`,
      );
      const status = latest.status.toUpperCase();
      if (status === expectedStatus.toUpperCase()) {
        return latest;
      }
      if (
        ['SUCCEEDED', 'FAILED', 'ROLLED_BACK', 'DEAD_LETTERED', 'CANCELLED'].includes(
          status,
        ) &&
        status !== expectedStatus.toUpperCase()
      ) {
        const lastError = this.runPsql(
          `SELECT last_error FROM orchestrator_workflows WHERE id = :'id';`,
          { id: workflowId },
        );
        throw new Error(
          `Workflow ${workflowId} reached unexpected terminal status ${status} (want ${expectedStatus}): last_error=${lastError}\n${this.dumpLogs()}`,
        );
      }
      await sleep(100);
    }
    throw new Error(
      `Timed out waiting for workflow ${workflowId} -> ${expectedStatus} (last=${latest?.status})\n${this.dumpLogs()}`,
    );
  }

  async syncActiveRelease(appId: string, releaseId: string): Promise<void> {
    this.runPsql(
      `UPDATE apps_applications SET active_release_id = :'release_id', updated_at = NOW() WHERE id = :'app_id';`,
      { app_id: appId, release_id: releaseId },
    );
    await this.evictCache([`apps:spec:v1:${appId}`], [`apps:app:${appId}`]);
  }

  async seedLiveObservabilityFiles(
    appId: string,
    nodeId: string,
    unitName: string,
    initialLogLines: string[],
  ): Promise<{ logFilePath: string; cgroupDir: string }> {
    const logsDir = path.join(this.appsRoot, appId, 'logs');
    fs.mkdirSync(logsDir, { recursive: true, mode: 0o750 });
    const logFilePath = path.join(logsDir, `${unitName}.log`);
    fs.writeFileSync(logFilePath, `${initialLogLines.join('\n')}\n`, 'utf8');

    const cgroupDir = path.join(this.cgroupRoot, 'system.slice', unitName);
    fs.mkdirSync(cgroupDir, { recursive: true, mode: 0o755 });
    fs.writeFileSync(
      path.join(cgroupDir, 'cpu.stat'),
      'usage_usec 42500000\nuser_usec 31000000\nsystem_usec 11500000\n',
      'utf8',
    );
    fs.writeFileSync(
      path.join(cgroupDir, 'memory.current'),
      String(128 * 1024 * 1024) + '\n',
      'utf8',
    );
    fs.writeFileSync(
      path.join(cgroupDir, 'memory.max'),
      String(512 * 1024 * 1024) + '\n',
      'utf8',
    );
    fs.writeFileSync(
      path.join(cgroupDir, 'memory.events'),
      'low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\n',
      'utf8',
    );
    fs.writeFileSync(path.join(cgroupDir, 'pids.current'), '7\n', 'utf8');

    const probeId = `prb_${crypto.randomBytes(6).toString('hex')}`;
    this.runPsql(
      `
      INSERT INTO telemetry_probe_results (id, app_id, node_id, probe_type, healthy, status_code, latency_ms, message, checked_at)
      VALUES (:'id', :'app_id', :'node_id', 'liveness', TRUE, 200, 18, 'ok', NOW());
      `,
      { id: probeId, app_id: appId, node_id: nodeId },
    );
    await this.evictCache(
      [
        `telemetry:summary:v1:app:${appId}:15m`,
        `telemetry:summary:v1:app:${appId}:1h`,
        `telemetry:summary:v1:app:${appId}:24h`,
      ],
      [`telemetry:analytics:app:${appId}`],
    );

    return { logFilePath, cgroupDir };
  }

  appendAppLogLine(appId: string, unitName: string, line: string): void {
    const logFilePath = path.join(this.appsRoot, appId, 'logs', `${unitName}.log`);
    fs.appendFileSync(logFilePath, `${line}\n`, 'utf8');
  }

  async enqueueAlertEvent(event: {
    id: string;
    app_id: string;
    node_id: string;
    condition: string;
    severity: 'info' | 'warning' | 'critical';
    deduplication_key: string;
    summary: string;
    detail?: string;
    value?: number;
    threshold?: number;
    fired_at?: string;
  }): Promise<void> {
    const payload = JSON.stringify({
      ...event,
      fired_at: event.fired_at ?? new Date().toISOString(),
    });
    await sendValkeyCommand(this.queuePort, ['XADD', ALERTS_STREAM, '*', 'payload', payload]);
  }

  async waitForWebhook(
    predicate: (wh: ReceivedWebhook) => boolean,
    timeoutMs = 15_000,
  ): Promise<ReceivedWebhook> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const match = this.receivedWebhooks.find(predicate);
      if (match) return match;
      await sleep(80);
    }
    throw new Error(
      `Timed out waiting for signed HMAC webhook delivery (received=${this.receivedWebhooks.length})\n${this.dumpLogs()}`,
    );
  }

  verifyHmacSignature(rawBody: Buffer, signatureHeader: string): boolean {
    const expected =
      'sha256=' +
      crypto.createHmac('sha256', this.webhookSecret).update(rawBody).digest('hex');
    const a = Buffer.from(signatureHeader, 'utf8');
    const b = Buffer.from(expected, 'utf8');
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  }
}
