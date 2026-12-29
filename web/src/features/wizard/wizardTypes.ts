import type {
  AppSpec,
  DBEngineType,
  MigrationPolicy,
  ProviderID,
  ReadinessProbe,
  Workflow,
} from '../../lib/types';

export type WizardStepNumber = 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10;

export interface WizardStepMeta {
  number: WizardStepNumber;
  shortTitle: string;
  title: string;
  description: string;
}

export const WIZARD_STEPS: readonly WizardStepMeta[] = [
  {
    number: 1,
    shortTitle: 'Type',
    title: 'Application Type',
    description: 'Select runtime provider and workload archetype',
  },
  {
    number: 2,
    shortTitle: 'Scope & Node',
    title: 'Scope, Domain & Target Server',
    description: 'Choose authorized Zone/Subzone, domains, and target/build nodes',
  },
  {
    number: 3,
    shortTitle: 'Runtime',
    title: 'Runtime Version',
    description: 'Pick installed runtime version on target host',
  },
  {
    number: 4,
    shortTitle: 'Source',
    title: 'Application Source',
    description: 'Configure Git repository, archive, directory, or precompiled binary',
  },
  {
    number: 5,
    shortTitle: 'Build & Start',
    title: 'Build & Startup Configuration',
    description: 'Framework presets, commands, workers, timers, and migration policy',
  },
  {
    number: 6,
    shortTitle: 'Env & Secrets',
    title: 'Environment Variables & Secrets',
    description: 'Encrypted key-value secrets, .env paste import, and environment scoping',
  },
  {
    number: 7,
    shortTitle: 'Resources',
    title: 'Port, Process & Resource Limits',
    description: 'Managed localhost port, process supervisor, and cgroups v2 quotas',
  },
  {
    number: 8,
    shortTitle: 'Database',
    title: 'Database & Cache Association',
    description: 'Attach registered PostgreSQL, MySQL, Redis, or Valkey engines',
  },
  {
    number: 9,
    shortTitle: 'SSL & Nginx',
    title: 'SSL/TLS & Nginx Configuration',
    description: 'ACME TLS challenges, routing, WebSockets/gRPC, SPA, and upstreams',
  },
  {
    number: 10,
    shortTitle: 'Review',
    title: 'Review & Provision',
    description: 'Dry-run config preview, preflight checklist, and live deployment stream',
  },
] as const;

export type SourceType = 'git' | 'archive' | 'directory' | 'binary';
export type GitAuthMethod = 'none' | 'deploy_key' | 'https_token';
export type EnvScope = 'production' | 'staging' | 'shared';
export type ProcessManager = 'systemd' | 'pm2';
export type AcmeChallengeType = 'http-01' | 'dns-01';
export type DnsProviderType = 'rfc2136' | 'webhook';
export type LoadBalanceStrategy = 'round_robin' | 'least_conn' | 'ip_hash';
export type DotnetDeployMode = 'fdd' | 'scd';
export type PythonServerType = 'gunicorn' | 'uvicorn' | 'hypercorn' | 'waitress';

export interface WorkerProcessDraft {
  id: string;
  name: string;
  command: string;
  kind: 'worker' | 'timer';
  schedule?: string;
}

export interface EnvVarDraft {
  id: string;
  key: string;
  value: string;
  envScope: EnvScope;
  isSecret: boolean;
  revealed: boolean;
}

export interface DBAttachmentDraft {
  id: string;
  engineId: string;
  engineName: string;
  engineType: DBEngineType;
  logicalDbName: string;
  dbUser: string;
  envPrefix: string;
  connectionDsn: string;
}

export interface ProxyUpstreamDraft {
  id: string;
  address: string;
  weight: number;
  maxFails: number;
  failTimeoutSec: number;
}

export interface StaticPathMapping {
  id: string;
  urlPrefix: string;
  filesystemPath: string;
}

export interface WizardDraft {
  // Step 1
  providerId: ProviderID;

  // Step 2
  name: string;
  slug: string;
  slugTouched: boolean;
  zoneId: string;
  subzoneId: string | null;
  workerOnly: boolean;
  primaryDomain: string;
  domainAliases: string;
  targetNodeId: string;
  useSplitBuildNode: boolean;
  buildNodeId: string;

  // Step 3
  runtimeVersion: string;
  useBun: boolean;
  skipRuntimeCheck: boolean;

  // Step 4
  sourceType: SourceType;
  gitUrl: string;
  gitRef: string;
  gitCommitSha: string;
  gitAuthMethod: GitAuthMethod;
  gitAuthSecret: string;
  gitWebhookAutoDeploy: boolean;
  artifactBlobId: string;
  artifactSha256: string;
  binaryName: string;
  existingDirPath: string;

  // Step 5
  frameworkId: string;
  frameworkAutoDetect: boolean;
  packageManager: string;
  workingDir: string;
  installCommand: string;
  buildCommand: string;
  startCommand: string;
  pythonServer: PythonServerType;
  dotnetDeployMode: DotnetDeployMode;
  dotnetEnvironment: string;
  dotnetSystemdNotify: boolean;
  phpUseOctane: boolean;
  workers: WorkerProcessDraft[];
  migrationPolicy: MigrationPolicy;
  migrationCommand: string;

  // Step 6
  activeEnvScope: EnvScope;
  envVars: EnvVarDraft[];

  // Step 7
  port: number;
  processManager: ProcessManager;
  workerCount: number;
  timeoutStopSec: number;
  cpuMillicores: number;
  memoryMb: number;
  diskGb: number;
  tasksMax: number;

  // Step 8
  dbAttachments: DBAttachmentDraft[];

  // Step 9
  enableTls: boolean;
  acmeChallenge: AcmeChallengeType;
  dnsProvider: DnsProviderType;
  dnsEndpoint: string;
  dnsZone: string;
  httpsRedirect: boolean;
  enableHsts: boolean;
  enableWebSockets: boolean;
  enableGrpc: boolean;
  spaFallback: boolean;
  enablePrecompression: boolean;
  immutableAssetCaching: boolean;
  proxyStrategy: LoadBalanceStrategy;
  proxyUpstreams: ProxyUpstreamDraft[];
  proxyRateLimitEnabled: boolean;
  proxyRateLimitRps: number;
  proxyRateLimitBurst: number;
  staticPaths: StaticPathMapping[];

  // Health probe defaults (from schema)
  readinessProbe: ReadinessProbe;
}

export interface WizardVisibility {
  needsRuntimeVersion: boolean;
  canSkipRuntimeForBinary: boolean;
  supportsBuildNode: boolean;
  supportsSourceStep: boolean;
  supportsBinarySource: boolean;
  supportsBuildStep: boolean;
  supportsPackageManager: boolean;
  supportsStartCommand: boolean;
  supportsWorkers: boolean;
  supportsMigrations: boolean;
  supportsPort: boolean;
  supportsPm2: boolean;
  zeroBackgroundFootprint: boolean;
  supportsWebSockets: boolean;
  supportsGrpc: boolean;
  supportsSpaFallback: boolean;
  supportsProxyUpstreams: boolean;
  supportsStaticPaths: boolean;
  usesPhpFpm: boolean;
}

export interface ProvisionResult {
  app: AppSpec;
  workflow: Workflow;
  secretsApplied: number;
  dbAttachmentsApplied: number;
}
