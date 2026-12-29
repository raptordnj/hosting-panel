import type {
  ProviderID,
  WizardFrameworkPreset,
  WizardRuntimeSchema,
} from '../../lib/types';
import type {
  EnvScope,
  EnvVarDraft,
  StaticPathMapping,
  WizardDraft,
  WizardVisibility,
} from './wizardTypes';

export const MIN_MANAGED_PORT = 10_000;
export const MAX_MANAGED_PORT = 60_000;

export const UPSTREAM_RUNTIME_VERSIONS: Record<ProviderID, readonly string[]> = {
  php: ['8.4', '8.3', '8.2'],
  nodejs: ['22.14.0', '20.19.0', '18.20.7'],
  python: ['3.13.2', '3.12.9', '3.11.11'],
  go: ['1.24.1', '1.23.7', '1.22.12'],
  dotnet: ['9.0', '8.0'],
  static: ['22.14.0', '20.19.0'],
  proxy: [],
};

export const FALLBACK_WIZARD_SCHEMAS: readonly WizardRuntimeSchema[] = [
  {
    provider_id: 'php',
    display_name: 'PHP',
    description:
      'Dedicated per-app PHP-FPM pools over 0660 Unix sockets with Composer v2, Laravel/Symfony/WordPress presets, and safe migration gating.',
    frameworks: [
      {
        id: 'laravel',
        name: 'Laravel',
        install_command: ['composer', 'install', '--no-dev', '--optimize-autoloader'],
        build_command: ['php', 'artisan', 'config:cache'],
        start_command: ['php-fpm'],
        static_paths: ['/storage/', '/build/'],
        supports_migrations: true,
      },
      {
        id: 'symfony',
        name: 'Symfony',
        install_command: ['composer', 'install', '--no-dev', '--optimize-autoloader'],
        build_command: ['php', 'bin/console', 'cache:warmup'],
        start_command: ['php-fpm'],
        static_paths: ['/assets/', '/bundles/'],
        supports_migrations: true,
      },
      {
        id: 'wordpress',
        name: 'WordPress',
        install_command: ['composer', 'install', '--no-dev'],
        start_command: ['php-fpm'],
        static_paths: ['/wp-content/uploads/'],
        supports_migrations: false,
      },
      {
        id: 'generic-php',
        name: 'Generic PHP',
        install_command: ['composer', 'install', '--no-dev'],
        start_command: ['php-fpm'],
        static_paths: ['/assets/'],
        supports_migrations: false,
      },
    ],
    package_managers: ['composer'],
    default_migration_policy: 'MANUAL_ONLY',
    supports_migrations: true,
    supports_workers: true,
    supports_port: false,
    supports_build: true,
    supports_pm2: false,
    supports_static_paths: true,
    default_probe: {
      probe_type: 'http',
      path: '/up',
      expected_status_code: 200,
      timeout_ms: 3000,
    },
    visible_fields: {
      fpm_pool: true,
      static_paths: true,
      migrations: true,
      workers: true,
      pm2: false,
    },
  },
  {
    provider_id: 'nodejs',
    display_name: 'Node.js / Bun',
    description:
      'Coexisting Node.js LTS/Current and optional Bun runtimes with systemd or isolated PM2 supervision, monorepo support, and WebSocket upgrades.',
    frameworks: [
      {
        id: 'nextjs',
        name: 'Next.js',
        install_command: ['pnpm', 'install', '--frozen-lockfile'],
        build_command: ['pnpm', 'build'],
        start_command: ['node', '.next/standalone/server.js'],
        supports_migrations: true,
      },
      {
        id: 'nestjs',
        name: 'NestJS',
        install_command: ['pnpm', 'install', '--frozen-lockfile'],
        build_command: ['pnpm', 'build'],
        start_command: ['node', 'dist/main.js'],
        supports_migrations: true,
      },
      {
        id: 'express',
        name: 'Express',
        install_command: ['npm', 'ci'],
        build_command: ['npm', 'run', 'build'],
        start_command: ['node', 'dist/index.js'],
        supports_migrations: false,
      },
      {
        id: 'fastify',
        name: 'Fastify',
        install_command: ['pnpm', 'install', '--frozen-lockfile'],
        build_command: ['pnpm', 'build'],
        start_command: ['node', 'dist/server.js'],
        supports_migrations: false,
      },
      {
        id: 'astro',
        name: 'Astro (SSR)',
        install_command: ['pnpm', 'install', '--frozen-lockfile'],
        build_command: ['pnpm', 'build'],
        start_command: ['node', 'dist/server/entry.mjs'],
        supports_migrations: false,
      },
    ],
    package_managers: ['pnpm', 'npm', 'yarn', 'bun', 'corepack'],
    default_migration_policy: 'MANUAL_ONLY',
    supports_migrations: true,
    supports_workers: true,
    supports_port: true,
    supports_build: true,
    supports_pm2: true,
    supports_static_paths: false,
    default_probe: {
      probe_type: 'http',
      path: '/healthz',
      expected_status_code: 200,
      timeout_ms: 3000,
    },
    visible_fields: {
      pm2: true,
      websockets: true,
      workers: true,
      migrations: true,
    },
  },
  {
    provider_id: 'python',
    display_name: 'Python',
    description:
      'Strict per-app virtualenv isolation with uv/Poetry/pip, Django/Flask/FastAPI presets, Gunicorn/Uvicorn servers, and direct /static/ & /media/ serving.',
    frameworks: [
      {
        id: 'django',
        name: 'Django',
        install_command: ['uv', 'pip', 'install', '-r', 'requirements.txt'],
        build_command: ['python', 'manage.py', 'collectstatic', '--noinput'],
        start_command: ['gunicorn', 'config.wsgi:application', '--workers', '2'],
        static_paths: ['/static/', '/media/'],
        supports_migrations: true,
      },
      {
        id: 'fastapi',
        name: 'FastAPI',
        install_command: ['uv', 'pip', 'install', '-r', 'requirements.txt'],
        start_command: ['uvicorn', 'app.main:app', '--host', '127.0.0.1'],
        static_paths: ['/static/'],
        supports_migrations: true,
      },
      {
        id: 'flask',
        name: 'Flask',
        install_command: ['pip', 'install', '-r', 'requirements.txt'],
        start_command: ['gunicorn', 'wsgi:app', '--workers', '2'],
        static_paths: ['/static/'],
        supports_migrations: true,
      },
    ],
    package_managers: ['uv', 'pip', 'poetry', 'pdm', 'pip-tools'],
    default_migration_policy: 'MANUAL_ONLY',
    supports_migrations: true,
    supports_workers: true,
    supports_port: true,
    supports_build: true,
    supports_pm2: false,
    supports_static_paths: true,
    default_probe: {
      probe_type: 'http',
      path: '/healthz',
      expected_status_code: 200,
      timeout_ms: 3000,
    },
    visible_fields: {
      static_paths: true,
      migrations: true,
      workers: true,
      pm2: false,
    },
  },
  {
    provider_id: 'go',
    display_name: 'Go',
    description:
      'Source builds with isolated module cache or zero-toolchain precompiled native binary deployments with ELF + SHA-256 verification.',
    frameworks: [
      {
        id: 'gin',
        name: 'Gin',
        install_command: ['go', 'mod', 'download'],
        build_command: ['go', 'build', '-ldflags=-s -w', '-o', 'bin/server', './cmd/server'],
        start_command: ['./bin/server'],
        supports_migrations: true,
      },
      {
        id: 'fiber',
        name: 'Fiber',
        install_command: ['go', 'mod', 'download'],
        build_command: ['go', 'build', '-ldflags=-s -w', '-o', 'bin/server', '.'],
        start_command: ['./bin/server'],
        supports_migrations: true,
      },
      {
        id: 'echo',
        name: 'Echo',
        install_command: ['go', 'mod', 'download'],
        build_command: ['go', 'build', '-ldflags=-s -w', '-o', 'bin/server', './cmd/api'],
        start_command: ['./bin/server'],
        supports_migrations: true,
      },
      {
        id: 'net-http',
        name: 'Standard net/http',
        install_command: ['go', 'mod', 'download'],
        build_command: ['go', 'build', '-ldflags=-s -w', '-o', 'bin/server', '.'],
        start_command: ['./bin/server'],
        supports_migrations: false,
      },
    ],
    package_managers: ['go'],
    default_migration_policy: 'MANUAL_ONLY',
    supports_migrations: true,
    supports_workers: true,
    supports_port: true,
    supports_build: true,
    supports_pm2: false,
    supports_static_paths: false,
    default_probe: {
      probe_type: 'http',
      path: '/healthz',
      expected_status_code: 200,
      timeout_ms: 2000,
    },
    visible_fields: {
      prebuilt_binary: true,
      grpc: true,
      workers: true,
      pm2: false,
    },
  },
  {
    provider_id: 'dotnet',
    display_name: 'ASP.NET Core',
    description:
      'Framework-Dependent (FDD) and Self-Contained (SCD) Kestrel deployments with separated build SDK vs production runtime and systemd Type=notify.',
    frameworks: [
      {
        id: 'aspnet-fdd',
        name: 'ASP.NET Core (FDD)',
        install_command: ['dotnet', 'restore'],
        build_command: ['dotnet', 'publish', '-c', 'Release', '-o', 'out'],
        start_command: ['dotnet', 'out/App.dll'],
        supports_migrations: true,
      },
      {
        id: 'aspnet-scd',
        name: 'ASP.NET Core (SCD)',
        install_command: ['dotnet', 'restore'],
        build_command: [
          'dotnet',
          'publish',
          '-c',
          'Release',
          '--self-contained',
          'true',
          '-r',
          'linux-x64',
          '-o',
          'out',
        ],
        start_command: ['./out/App'],
        supports_migrations: true,
      },
      {
        id: 'dotnet-worker',
        name: '.NET Worker Service',
        install_command: ['dotnet', 'restore'],
        build_command: ['dotnet', 'publish', '-c', 'Release', '-o', 'out'],
        start_command: ['dotnet', 'out/Worker.dll'],
        supports_migrations: false,
      },
    ],
    package_managers: ['dotnet'],
    default_migration_policy: 'MANUAL_ONLY',
    supports_migrations: true,
    supports_workers: true,
    supports_port: true,
    supports_build: true,
    supports_pm2: false,
    supports_static_paths: false,
    default_probe: {
      probe_type: 'http',
      path: '/health',
      expected_status_code: 200,
      timeout_ms: 3000,
    },
    visible_fields: {
      prebuilt_binary: true,
      grpc: true,
      workers: true,
      pm2: false,
    },
  },
  {
    provider_id: 'static',
    display_name: 'Static Website',
    description:
      'Pure HTML/CSS/JS and compiled SPAs/SSGs served directly by Nginx with SPA fallback, Brotli/Gzip pre-compression, and zero background processes.',
    frameworks: [
      {
        id: 'vite-react',
        name: 'Vite / React / Vue',
        install_command: ['pnpm', 'install', '--frozen-lockfile'],
        build_command: ['pnpm', 'build'],
        supports_migrations: false,
      },
      {
        id: 'hugo',
        name: 'Hugo SSG',
        build_command: ['hugo', '--minify'],
        supports_migrations: false,
      },
      {
        id: 'html-static',
        name: 'Pure HTML / CSS / JS',
        supports_migrations: false,
      },
    ],
    package_managers: ['pnpm', 'npm', 'yarn', 'none'],
    default_migration_policy: 'MANUAL_ONLY',
    supports_migrations: false,
    supports_workers: false,
    supports_port: false,
    supports_build: true,
    supports_pm2: false,
    supports_static_paths: false,
    default_probe: {
      probe_type: 'http',
      path: '/',
      expected_status_code: 200,
      timeout_ms: 2000,
    },
    visible_fields: {
      spa_fallback: true,
      zero_footprint: true,
      pm2: false,
    },
  },
  {
    provider_id: 'proxy',
    display_name: 'Reverse Proxy',
    description:
      'Managed Nginx proxy vhost for external or internal upstream pools with passive health checks, rate limiting, WebSocket/gRPC, and ACME TLS.',
    frameworks: [
      {
        id: 'nginx-proxy',
        name: 'Managed Nginx Upstream Pool',
        supports_migrations: false,
      },
    ],
    package_managers: [],
    default_migration_policy: 'MANUAL_ONLY',
    supports_migrations: false,
    supports_workers: false,
    supports_port: false,
    supports_build: false,
    supports_pm2: false,
    supports_static_paths: false,
    default_probe: {
      probe_type: 'http',
      path: '/',
      expected_status_code: 200,
      timeout_ms: 2000,
    },
    visible_fields: {
      proxy_upstreams: true,
      rate_limit: true,
      websockets: true,
      grpc: true,
      zero_footprint: true,
      pm2: false,
    },
  },
];

export function mergeWizardSchemas(
  remoteSchemas?: readonly WizardRuntimeSchema[],
): WizardRuntimeSchema[] {
  if (!remoteSchemas || remoteSchemas.length === 0) {
    return [...FALLBACK_WIZARD_SCHEMAS];
  }

  const remoteById = new Map<ProviderID, WizardRuntimeSchema>();
  for (const s of remoteSchemas) {
    remoteById.set(s.provider_id, s);
  }

  return FALLBACK_WIZARD_SCHEMAS.map((fallback) => {
    const remote = remoteById.get(fallback.provider_id);
    if (!remote) return fallback;
    return {
      ...fallback,
      ...remote,
      frameworks:
        remote.frameworks && remote.frameworks.length > 0
          ? remote.frameworks
          : fallback.frameworks,
      package_managers:
        remote.package_managers && remote.package_managers.length > 0
          ? remote.package_managers
          : fallback.package_managers,
      visible_fields: {
        ...fallback.visible_fields,
        ...remote.visible_fields,
      },
      // Enforce safety invariants regardless of partial remote payloads
      supports_pm2:
        fallback.provider_id === 'nodejs'
          ? (remote.supports_pm2 ?? true)
          : false,
    };
  });
}

export function getRuntimeSchema(
  schemas: readonly WizardRuntimeSchema[],
  providerId: ProviderID,
): WizardRuntimeSchema {
  return (
    schemas.find((s) => s.provider_id === providerId) ??
    FALLBACK_WIZARD_SCHEMAS.find((s) => s.provider_id === providerId) ??
    FALLBACK_WIZARD_SCHEMAS[0]
  );
}

export function getVisibleControls(
  schema: WizardRuntimeSchema,
  draft: WizardDraft,
): WizardVisibility {
  const pid = schema.provider_id;
  const zeroFootprint = pid === 'static' || pid === 'proxy';
  const usesPhpFpm = pid === 'php' && !draft.phpUseOctane;
  const supportsBinarySource = pid === 'go' || pid === 'dotnet';
  const isBinary = draft.sourceType === 'binary' && supportsBinarySource;

  return {
    needsRuntimeVersion: !zeroFootprint,
    canSkipRuntimeForBinary: supportsBinarySource,
    supportsBuildNode: pid !== 'proxy' && !isBinary,
    supportsSourceStep: pid !== 'proxy',
    supportsBinarySource,
    supportsBuildStep: pid !== 'proxy',
    supportsPackageManager:
      !isBinary && (schema.package_managers?.length ?? 0) > 0,
    supportsStartCommand: pid !== 'static' && pid !== 'proxy' && !usesPhpFpm,
    supportsWorkers: schema.supports_workers && !zeroFootprint,
    supportsMigrations: schema.supports_migrations && !zeroFootprint,
    supportsPort:
      !zeroFootprint &&
      !draft.workerOnly &&
      (schema.supports_port || draft.phpUseOctane),
    supportsPm2: pid === 'nodejs' && (schema.supports_pm2 ?? true),
    zeroBackgroundFootprint: zeroFootprint,
    supportsWebSockets: pid !== 'static' && !draft.workerOnly,
    supportsGrpc:
      (pid === 'go' ||
        pid === 'dotnet' ||
        pid === 'nodejs' ||
        pid === 'python' ||
        pid === 'proxy') &&
      !draft.workerOnly,
    supportsSpaFallback: pid === 'static',
    supportsProxyUpstreams: pid === 'proxy',
    supportsStaticPaths:
      (pid === 'python' || pid === 'php' || Boolean(schema.supports_static_paths)) &&
      !draft.workerOnly,
    usesPhpFpm,
  };
}

export function slugifyAppName(name: string): string {
  return name
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 60);
}

export function allocateManagedPort(usedPorts: readonly number[] = []): number {
  const used = new Set(usedPorts);
  for (let candidate = 10_080; candidate <= MAX_MANAGED_PORT; candidate += 1) {
    if (!used.has(candidate)) {
      return candidate;
    }
  }
  return MIN_MANAGED_PORT;
}

export function pickNextFreePort(
  currentPort: number,
  usedPorts: readonly number[] = [],
): number {
  const used = new Set([...usedPorts, currentPort]);
  const start =
    currentPort >= MIN_MANAGED_PORT && currentPort < MAX_MANAGED_PORT
      ? currentPort + 1
      : MIN_MANAGED_PORT;
  for (let p = start; p <= MAX_MANAGED_PORT; p += 1) {
    if (!used.has(p)) return p;
  }
  for (let p = MIN_MANAGED_PORT; p < start; p += 1) {
    if (!used.has(p)) return p;
  }
  return MIN_MANAGED_PORT;
}

export function calculatePhpFpmMaxChildren(memoryMb: number): number {
  const headroomMb = Math.max(64, Math.floor(memoryMb * 0.2));
  const usableMb = Math.max(64, memoryMb - headroomMb);
  const perWorkerEstimateMb = 48;
  return Math.max(2, Math.floor(usableMb / perWorkerEstimateMb));
}

function defaultStaticPathsFor(
  providerId: ProviderID,
  preset?: WizardFrameworkPreset,
): StaticPathMapping[] {
  const raw = preset?.static_paths ?? (providerId === 'python' ? ['/static/', '/media/'] : providerId === 'php' ? ['/storage/'] : []);
  return raw.map((prefix, idx) => ({
    id: `sp-${providerId}-${idx}`,
    urlPrefix: prefix,
    filesystemPath:
      prefix === '/media/'
        ? '/srv/apps/<app>/shared/media/'
        : prefix === '/storage/'
          ? '/srv/apps/<app>/shared/storage/app/public/'
          : `/srv/apps/<app>/current${prefix}`,
  }));
}

function defaultMigrationCommandFor(
  providerId: ProviderID,
  frameworkId: string,
): string {
  if (providerId === 'php' && frameworkId === 'laravel') {
    return 'php artisan migrate --force';
  }
  if (providerId === 'php' && frameworkId === 'symfony') {
    return 'php bin/console doctrine:migrations:migrate --no-interaction';
  }
  if (providerId === 'python' && frameworkId === 'django') {
    return 'python manage.py migrate --noinput';
  }
  if (providerId === 'python') {
    return 'alembic upgrade head';
  }
  if (providerId === 'nodejs') {
    return 'npx prisma migrate deploy';
  }
  if (providerId === 'dotnet') {
    return 'dotnet ef database update';
  }
  return '';
}

export function createInitialWizardDraft(
  providerId: ProviderID = 'nodejs',
  schemas: readonly WizardRuntimeSchema[] = FALLBACK_WIZARD_SCHEMAS,
): WizardDraft {
  const schema = getRuntimeSchema(schemas, providerId);
  const firstFramework = schema.frameworks[0];
  const zeroFootprint = providerId === 'static' || providerId === 'proxy';

  return {
    providerId,
    name: '',
    slug: '',
    slugTouched: false,
    zoneId: '',
    subzoneId: null,
    workerOnly: false,
    primaryDomain: '',
    domainAliases: '',
    targetNodeId: '',
    useSplitBuildNode: false,
    buildNodeId: '',

    runtimeVersion: UPSTREAM_RUNTIME_VERSIONS[providerId][0] ?? '',
    useBun: false,
    skipRuntimeCheck: zeroFootprint,

    sourceType: 'git',
    gitUrl: '',
    gitRef: 'main',
    gitCommitSha: '',
    gitAuthMethod: 'none',
    gitAuthSecret: '',
    gitWebhookAutoDeploy: false,
    artifactBlobId: '',
    artifactSha256: '',
    binaryName: providerId === 'go' ? 'server' : providerId === 'dotnet' ? 'App' : '',
    existingDirPath: '',

    frameworkId: firstFramework?.id ?? '',
    frameworkAutoDetect: true,
    packageManager: schema.package_managers?.[0] ?? '',
    workingDir: '',
    installCommand: firstFramework?.install_command?.join(' ') ?? '',
    buildCommand: firstFramework?.build_command?.join(' ') ?? '',
    startCommand: firstFramework?.start_command?.join(' ') ?? '',
    pythonServer: firstFramework?.id === 'fastapi' ? 'uvicorn' : 'gunicorn',
    dotnetDeployMode: firstFramework?.id === 'aspnet-scd' ? 'scd' : 'fdd',
    dotnetEnvironment: 'Production',
    dotnetSystemdNotify: true,
    phpUseOctane: false,
    workers: [],
    migrationPolicy: schema.default_migration_policy ?? 'MANUAL_ONLY',
    migrationCommand: defaultMigrationCommandFor(
      providerId,
      firstFramework?.id ?? '',
    ),

    activeEnvScope: 'production',
    envVars: [],

    port: zeroFootprint || providerId === 'php' ? 0 : allocateManagedPort(),
    processManager: 'systemd',
    workerCount: 2,
    timeoutStopSec: 30,
    cpuMillicores: zeroFootprint ? 0 : 1000,
    memoryMb: zeroFootprint ? 0 : 512,
    diskGb: providerId === 'proxy' ? 0 : 5,
    tasksMax: zeroFootprint ? 0 : 128,

    dbAttachments: [],

    enableTls: true,
    acmeChallenge: 'http-01',
    dnsProvider: 'rfc2136',
    dnsEndpoint: '',
    dnsZone: '',
    httpsRedirect: true,
    enableHsts: true,
    enableWebSockets: providerId === 'nodejs' || providerId === 'proxy',
    enableGrpc: false,
    spaFallback: providerId === 'static',
    enablePrecompression: providerId === 'static',
    immutableAssetCaching: providerId === 'static',
    proxyStrategy: 'round_robin',
    proxyUpstreams:
      providerId === 'proxy'
        ? [
            {
              id: 'up-1',
              address: '10.0.1.10:8080',
              weight: 1,
              maxFails: 3,
              failTimeoutSec: 30,
            },
          ]
        : [],
    proxyRateLimitEnabled: providerId === 'proxy',
    proxyRateLimitRps: 20,
    proxyRateLimitBurst: 40,
    staticPaths: defaultStaticPathsFor(providerId, firstFramework),

    readinessProbe: schema.default_probe ?? {
      probe_type: 'http',
      path: '/healthz',
      expected_status_code: 200,
      timeout_ms: 3000,
    },
  };
}

export function applyProviderDefaults(
  prev: WizardDraft,
  schema: WizardRuntimeSchema,
  usedPorts: readonly number[] = [],
): WizardDraft {
  const fresh = createInitialWizardDraft(schema.provider_id, [schema]);
  const zeroFootprint =
    schema.provider_id === 'static' || schema.provider_id === 'proxy';

  return {
    ...fresh,
    // Preserve user identity, scope, domain, and node selections across Step 1 switches
    name: prev.name,
    slug: prev.slug,
    slugTouched: prev.slugTouched,
    zoneId: prev.zoneId,
    subzoneId: prev.subzoneId,
    primaryDomain: prev.primaryDomain,
    domainAliases: prev.domainAliases,
    targetNodeId: prev.targetNodeId,
    useSplitBuildNode:
      schema.provider_id === 'proxy' ? false : prev.useSplitBuildNode,
    buildNodeId: schema.provider_id === 'proxy' ? '' : prev.buildNodeId,
    workerOnly: zeroFootprint ? false : prev.workerOnly,
    port:
      zeroFootprint || schema.provider_id === 'php' || prev.workerOnly
        ? 0
        : prev.port >= MIN_MANAGED_PORT && prev.port <= MAX_MANAGED_PORT
          ? prev.port
          : allocateManagedPort(usedPorts),
    envVars: prev.envVars,
    activeEnvScope: prev.activeEnvScope,
    dbAttachments: prev.dbAttachments,
  };
}

export function applyFrameworkPreset(
  prev: WizardDraft,
  preset: WizardFrameworkPreset,
): WizardDraft {
  const nextDotnetMode =
    prev.providerId === 'dotnet'
      ? preset.id === 'aspnet-scd'
        ? 'scd'
        : 'fdd'
      : prev.dotnetDeployMode;

  const nextPythonServer =
    prev.providerId === 'python'
      ? preset.id === 'fastapi'
        ? 'uvicorn'
        : 'gunicorn'
      : prev.pythonServer;

  return {
    ...prev,
    frameworkId: preset.id,
    installCommand: preset.install_command?.join(' ') ?? '',
    buildCommand: preset.build_command?.join(' ') ?? '',
    startCommand: preset.start_command?.join(' ') ?? '',
    dotnetDeployMode: nextDotnetMode,
    pythonServer: nextPythonServer,
    migrationCommand: defaultMigrationCommandFor(prev.providerId, preset.id),
    staticPaths:
      preset.static_paths && preset.static_paths.length > 0
        ? defaultStaticPathsFor(prev.providerId, preset)
        : prev.staticPaths,
  };
}

/**
 * Parses `.env` text into masked EnvVarDraft rows.
 * All imported values default to `isSecret: true` and `revealed: false` (`********`).
 */
export function parseDotEnv(
  raw: string,
  envScope: EnvScope = 'production',
): EnvVarDraft[] {
  const rows: EnvVarDraft[] = [];
  const lines = raw.split(/\r?\n/);

  for (let i = 0; i < lines.length; i += 1) {
    let line = lines[i].trim();
    if (!line || line.startsWith('#')) {
      continue;
    }
    if (line.startsWith('export ')) {
      line = line.slice(7).trim();
    }
    const eqIndex = line.indexOf('=');
    if (eqIndex <= 0) {
      continue;
    }
    const key = line.slice(0, eqIndex).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) {
      continue;
    }

    let value = line.slice(eqIndex + 1).trim();
    if (value.startsWith('"') && value.endsWith('"') && value.length >= 2) {
      value = value
        .slice(1, -1)
        .replace(/\\n/g, '\n')
        .replace(/\\"/g, '"')
        .replace(/\\\\/g, '\\');
    } else if (
      value.startsWith("'") &&
      value.endsWith("'") &&
      value.length >= 2
    ) {
      value = value.slice(1, -1);
    } else {
      const commentIdx = value.indexOf(' #');
      if (commentIdx >= 0) {
        value = value.slice(0, commentIdx).trim();
      }
    }

    rows.push({
      id: `env-${key}-${Date.now()}-${i}`,
      key,
      value,
      envScope,
      isSecret: true,
      revealed: false,
    });
  }

  return rows;
}

export function parseCsvDomains(raw: string): string[] {
  return raw
    .split(/[\s,]+/)
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
}

export function parseArgv(command: string): string[] | undefined {
  const trimmed = command.trim();
  if (!trimmed) return undefined;
  const parts: string[] = [];
  let current = '';
  let quote: '"' | "'" | null = null;

  for (let i = 0; i < trimmed.length; i += 1) {
    const ch = trimmed[i];
    if (quote) {
      if (ch === quote) {
        quote = null;
      } else {
        current += ch;
      }
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (current) {
        parts.push(current);
        current = '';
      }
    } else {
      current += ch;
    }
  }
  if (current) parts.push(current);
  return parts.length > 0 ? parts : undefined;
}

export interface DryRunPreviews {
  nginxConfig: string;
  systemdUnit: string | null;
  fpmPoolConfig: string | null;
}

export function generateDryRunPreviews(
  draft: WizardDraft,
  schema: WizardRuntimeSchema,
): DryRunPreviews {
  const slug = draft.slug || 'my-app';
  const shortId = slug.replace(/[^a-z0-9]/g, '').slice(0, 12) || 'app01';
  const appUser = `app_${shortId}`;
  const aliases = parseCsvDomains(draft.domainAliases);
  const serverNames = [draft.primaryDomain || `${slug}.example.com`, ...aliases].join(' ');
  const visibility = getVisibleControls(schema, draft);

  // 1. Nginx Configuration Preview
  let nginxConfig = '';
  if (draft.workerOnly) {
    nginxConfig = `# Worker-only workload (${slug}) — no Nginx vhost provisioned.`;
  } else {
    const lines: string[] = [];
    if (draft.providerId === 'proxy') {
      lines.push(`upstream ${slug}_pool {`);
      if (draft.proxyStrategy !== 'round_robin') {
        lines.push(`    ${draft.proxyStrategy};`);
      }
      for (const up of draft.proxyUpstreams) {
        lines.push(
          `    server ${up.address} weight=${up.weight} max_fails=${up.maxFails} fail_timeout=${up.failTimeoutSec}s;`,
        );
      }
      lines.push('}');
      lines.push('');
      if (draft.proxyRateLimitEnabled) {
        lines.push(
          `limit_req_zone $binary_remote_addr zone=${slug}_ratelimit:10m rate=${Math.max(1, draft.proxyRateLimitRps)}r/s;`,
        );
        lines.push('');
      }
    }

    if (draft.enableTls && draft.httpsRedirect) {
      lines.push('server {');
      lines.push('    listen 80;');
      lines.push(`    server_name ${serverNames};`);
      if (draft.acmeChallenge === 'http-01') {
        lines.push('    location /.well-known/acme-challenge/ { root /var/lib/hosting-panel/acme; }');
      }
      lines.push('    location / { return 301 https://$host$request_uri; }');
      lines.push('}');
      lines.push('');
    }

    lines.push('server {');
    lines.push(draft.enableTls ? '    listen 443 ssl http2;' : '    listen 80;');
    lines.push(`    server_name ${serverNames};`);
    if (draft.enableTls) {
      lines.push(`    ssl_certificate /etc/platform/tls/${slug}/fullchain.pem;`);
      lines.push(`    ssl_certificate_key /etc/platform/tls/${slug}/privkey.pem;`);
      lines.push(`    # ACME challenge: ${draft.acmeChallenge.toUpperCase()}`);
      if (draft.enableHsts) {
        lines.push(
          '    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;',
        );
      }
    }

    if (draft.providerId === 'static') {
      lines.push(`    root /srv/apps/${slug}/current/dist;`);
      lines.push('    index index.html;');
      if (draft.enablePrecompression) {
        lines.push('    gzip_static on;');
        lines.push('    brotli_static on;');
      }
      if (draft.immutableAssetCaching) {
        lines.push('    location /assets/ { add_header Cache-Control "public, max-age=31536000, immutable"; }');
      }
      lines.push(
        draft.spaFallback
          ? '    location / { try_files $uri $uri/ /index.html; }'
          : '    location / { try_files $uri $uri/ =404; }',
      );
    } else if (visibility.usesPhpFpm) {
      lines.push(`    root /srv/apps/${slug}/current/public;`);
      lines.push('    index index.php index.html;');
      for (const sp of draft.staticPaths) {
        lines.push(`    location ${sp.urlPrefix} { alias ${sp.filesystemPath}; expires 30d; }`);
      }
      lines.push('    location / { try_files $uri $uri/ /index.php?$query_string; }');
      lines.push('    location ~ \\.php$ {');
      lines.push('        include fastcgi_params;');
      lines.push(`        fastcgi_pass unix:/run/php-fpm/${appUser}.sock;`);
      lines.push('        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;');
      lines.push('    }');
    } else if (draft.providerId === 'proxy') {
      lines.push('    location / {');
      if (draft.proxyRateLimitEnabled) {
        lines.push(
          `        limit_req zone=${slug}_ratelimit burst=${draft.proxyRateLimitBurst} nodelay;`,
        );
      }
      lines.push(
        draft.enableGrpc
          ? `        grpc_pass grpc://${slug}_pool;`
          : `        proxy_pass http://${slug}_pool;`,
      );
      lines.push('        proxy_set_header Host $host;');
      lines.push('        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;');
      lines.push('        proxy_set_header X-Forwarded-Proto $scheme;');
      if (draft.enableWebSockets) {
        lines.push('        proxy_http_version 1.1;');
        lines.push('        proxy_set_header Upgrade $http_upgrade;');
        lines.push('        proxy_set_header Connection "upgrade";');
      }
      lines.push('    }');
    } else {
      for (const sp of draft.staticPaths) {
        lines.push(`    location ${sp.urlPrefix} { alias ${sp.filesystemPath}; expires 30d; }`);
      }
      lines.push('    location / {');
      lines.push(
        draft.enableGrpc
          ? `        grpc_pass grpc://127.0.0.1:${draft.port};`
          : `        proxy_pass http://127.0.0.1:${draft.port};`,
      );
      lines.push('        proxy_set_header Host $host;');
      lines.push('        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;');
      lines.push('        proxy_set_header X-Forwarded-Proto $scheme;');
      if (draft.enableWebSockets) {
        lines.push('        proxy_http_version 1.1;');
        lines.push('        proxy_set_header Upgrade $http_upgrade;');
        lines.push('        proxy_set_header Connection "upgrade";');
      }
      lines.push('    }');
    }

    lines.push('}');
    nginxConfig = lines.join('\n');
  }

  // 2. systemd Unit Preview
  let systemdUnit: string | null = null;
  if (!visibility.zeroBackgroundFootprint) {
    const execStart = visibility.usesPhpFpm
      ? `/usr/sbin/php-fpm${draft.runtimeVersion} --nodaemonize --fpm-config /etc/php/${draft.runtimeVersion}/fpm/pool.d/${appUser}.conf`
      : draft.providerId === 'nodejs' && draft.processManager === 'pm2'
        ? `/opt/runtimes/node/${draft.runtimeVersion}/bin/pm2-runtime start ecosystem.config.cjs`
        : draft.startCommand || './bin/server';

    const cpuQuotaPct = Math.max(10, Math.round(draft.cpuMillicores / 10));
    const unitLines = [
      '[Unit]',
      `Description=Hosting Panel App (${slug} — ${schema.display_name})`,
      'After=network-online.target',
      '',
      '[Service]',
      draft.providerId === 'dotnet' && draft.dotnetSystemdNotify
        ? 'Type=notify'
        : 'Type=simple',
      `User=${appUser}`,
      `Group=${appUser}`,
      `WorkingDirectory=/srv/apps/${slug}/current${draft.workingDir ? `/${draft.workingDir}` : ''}`,
      `EnvironmentFile=/etc/platform/secrets/${slug}.env`,
      ...(draft.providerId === 'nodejs' && draft.processManager === 'pm2'
        ? [`Environment=PM2_HOME=/srv/apps/${slug}/.pm2`]
        : []),
      ...(draft.port > 0 ? [`Environment=PORT=${draft.port}`] : []),
      `ExecStart=${execStart}`,
      'Restart=on-failure',
      'RestartSec=3s',
      'StartLimitIntervalSec=60',
      'StartLimitBurst=5',
      `TimeoutStopSec=${draft.timeoutStopSec}s`,
      `CPUQuota=${cpuQuotaPct}%`,
      `MemoryHigh=${Math.max(64, Math.floor(draft.memoryMb * 0.85))}M`,
      `MemoryMax=${draft.memoryMb}M`,
      `TasksMax=${draft.tasksMax}`,
      'OOMPolicy=kill',
      'NoNewPrivileges=true',
      'PrivateTmp=true',
      'ProtectSystem=strict',
      'ProtectHome=true',
      'ProtectKernelTunables=true',
      'ProtectControlGroups=true',
      'RestrictSUIDSGID=true',
      `ReadWritePaths=/srv/apps/${slug}/shared /srv/apps/${slug}/logs`,
      'CapabilityBoundingSet=',
      '',
      '[Install]',
      'WantedBy=multi-user.target',
    ];
    systemdUnit = unitLines.join('\n');
  }

  // 3. PHP-FPM Pool Preview
  let fpmPoolConfig: string | null = null;
  if (visibility.usesPhpFpm) {
    const maxChildren = calculatePhpFpmMaxChildren(draft.memoryMb);
    fpmPoolConfig = [
      `[${appUser}]`,
      `user = ${appUser}`,
      `group = ${appUser}`,
      `listen = /run/php-fpm/${appUser}.sock`,
      `listen.owner = ${appUser}`,
      'listen.group = www-data',
      'listen.mode = 0660',
      'pm = dynamic',
      `pm.max_children = ${maxChildren}`,
      `pm.start_servers = ${Math.max(1, Math.floor(maxChildren / 4))}`,
      `pm.min_spare_servers = ${Math.max(1, Math.floor(maxChildren / 4))}`,
      `pm.max_spare_servers = ${Math.max(2, Math.floor(maxChildren / 2))}`,
      `php_admin_value[open_basedir] = /srv/apps/${slug}:/tmp`,
      `php_admin_value[upload_tmp_dir] = /srv/apps/${slug}/shared/tmp`,
      `php_admin_value[session.save_path] = /srv/apps/${slug}/shared/sessions`,
    ].join('\n');
  }

  return { nginxConfig, systemdUnit, fpmPoolConfig };
}
