import { useEffect, useState } from 'react';
import { api } from '../../lib/api';
import { queryKeys } from '../../lib/queryClient';
import type {
  CreateAppRequest,
  DeploymentStreamEvent,
  DeployRequest,
  PreflightRequest,
} from '../../lib/types';
import { parseArgv, parseCsvDomains, slugifyAppName } from './wizardSchema';
import type {
  ProvisionResult,
  WizardDraft,
  WizardVisibility,
} from './wizardTypes';

const TERMINAL_STATUSES = new Set([
  'SUCCEEDED',
  'FAILED',
  'ROLLED_BACK',
  'DEAD_LETTERED',
]);

function makeIdempotencyKey(slug: string): string {
  const rand = Math.random().toString(36).slice(2, 10);
  return `wizard-${slug || 'app'}-${Date.now()}-${rand}`;
}

export function buildPreflightRequest(
  draft: WizardDraft,
  visibility: WizardVisibility,
): PreflightRequest {
  const aliases = parseCsvDomains(draft.domainAliases);
  return {
    zone_id: draft.zoneId,
    subzone_id: draft.subzoneId,
    build_node_id:
      draft.useSplitBuildNode && draft.buildNodeId
        ? draft.buildNodeId
        : undefined,
    target_node_id: draft.targetNodeId,
    provider_id: draft.providerId,
    runtime_version: draft.skipRuntimeCheck ? undefined : draft.runtimeVersion,
    primary_domain: draft.workerOnly
      ? undefined
      : draft.primaryDomain || undefined,
    domains: draft.workerOnly ? [] : aliases,
    port: visibility.supportsPort ? draft.port : 0,
    worker_only: draft.workerOnly,
    skip_runtime_check:
      draft.skipRuntimeCheck || visibility.zeroBackgroundFootprint,
    quota: {
      apps: 1,
      cpu_millicores: visibility.zeroBackgroundFootprint
        ? 0
        : draft.cpuMillicores,
      memory_mb: visibility.zeroBackgroundFootprint ? 0 : draft.memoryMb,
      disk_gb: draft.providerId === 'proxy' ? 0 : draft.diskGb,
    },
  };
}

export async function provisionApplication(
  draft: WizardDraft,
  visibility: WizardVisibility,
): Promise<ProvisionResult> {
  const cleanSlug = draft.slug || slugifyAppName(draft.name) || 'new-app';
  const aliases = parseCsvDomains(draft.domainAliases);

  const createReq: CreateAppRequest = {
    name: draft.name.trim() || cleanSlug,
    slug: cleanSlug,
    zone_id: draft.zoneId,
    subzone_id: draft.subzoneId,
    build_node_id:
      draft.useSplitBuildNode && draft.buildNodeId
        ? draft.buildNodeId
        : draft.targetNodeId || undefined,
    target_node_id: draft.targetNodeId || undefined,
    provider_id: draft.providerId,
    runtime_version: draft.skipRuntimeCheck
      ? undefined
      : draft.runtimeVersion || undefined,
    migration_policy: draft.migrationPolicy,
    port: visibility.supportsPort ? draft.port : undefined,
    primary_domain: draft.workerOnly
      ? undefined
      : draft.primaryDomain || undefined,
    domains: draft.workerOnly ? undefined : aliases,
    resources: {
      cpu_millicores: visibility.zeroBackgroundFootprint
        ? 0
        : draft.cpuMillicores,
      memory_mb: visibility.zeroBackgroundFootprint ? 0 : draft.memoryMb,
      disk_gb: draft.providerId === 'proxy' ? 0 : draft.diskGb,
      tasks_max: visibility.zeroBackgroundFootprint ? 0 : draft.tasksMax,
    },
  };

  // 1. Create AppSpec
  const createdApp = await api.apps.createApp(createReq);

  // 2. Store AES-256-GCM encrypted secrets if any configured
  // Scope precedence for initial production app: staging -> shared -> production wins
  let secretsApplied = 0;
  if (draft.envVars.length > 0) {
    const kv: Record<string, string> = {};
    for (const row of draft.envVars) {
      if (row.envScope === 'staging') kv[row.key] = row.value;
    }
    for (const row of draft.envVars) {
      if (row.envScope === 'shared') kv[row.key] = row.value;
    }
    for (const row of draft.envVars) {
      if (row.envScope === 'production') kv[row.key] = row.value;
    }
    await api.apps.setSecrets(createdApp.id, kv);
    secretsApplied = Object.keys(kv).length;
  }

  // 3. Attach registered DB/Cache engines if any configured
  let dbAttachmentsApplied = 0;
  for (const att of draft.dbAttachments) {
    await api.apps.attachDB(createdApp.id, {
      engine_id: att.engineId,
      logical_db_name: att.logicalDbName,
      db_user: att.dbUser,
      env_prefix: att.envPrefix,
      connection_dsn: att.connectionDsn,
    });
    dbAttachmentsApplied += 1;
  }

  // 4. Trigger 9-stage transactional deployment workflow
  const deployReq: DeployRequest = {
    idempotency_key: makeIdempotencyKey(createdApp.slug),
    git_url: draft.sourceType === 'git' ? draft.gitUrl || undefined : undefined,
    git_ref: draft.sourceType === 'git' ? draft.gitRef || undefined : undefined,
    commit_sha:
      draft.sourceType === 'git' ? draft.gitCommitSha || undefined : undefined,
    artifact_blob_id:
      draft.sourceType === 'archive' || draft.sourceType === 'binary'
        ? draft.artifactBlobId || undefined
        : undefined,
    artifact_sha256:
      draft.sourceType === 'archive' || draft.sourceType === 'binary'
        ? draft.artifactSha256 || undefined
        : undefined,
    artifact_type:
      draft.sourceType === 'binary' ? 'native_binary' : draft.sourceType,
    binary_name:
      draft.sourceType === 'binary' ? draft.binaryName || undefined : undefined,
    skip_build: draft.sourceType === 'binary' || draft.providerId === 'proxy',
    build_command: parseArgv(draft.buildCommand),
    exec_start: parseArgv(draft.startCommand),
    port: visibility.supportsPort ? draft.port : undefined,
    migration_policy: draft.migrationPolicy,
    migration_command: parseArgv(draft.migrationCommand),
    readiness_probe: draft.workerOnly ? undefined : draft.readinessProbe,
  };

  const workflow = await api.workflows.submitDeploy(createdApp.id, deployReq);

  return {
    app: createdApp,
    workflow,
    secretsApplied,
    dbAttachmentsApplied,
  };
}

export function getProvisionInvalidateKeys(res: ProvisionResult) {
  return [
    queryKeys.apps.all,
    queryKeys.apps.detail(res.app.id),
    queryKeys.apps.workflows(res.app.id),
    queryKeys.apps.secretsMasked(res.app.id),
    queryKeys.apps.dbAttachments(res.app.id),
  ];
}

export type StreamConnectionState =
  | 'idle'
  | 'connecting'
  | 'streaming'
  | 'completed'
  | 'error';

export function useDeploymentStream(provisionResult: ProvisionResult | null) {
  const [streamEvents, setStreamEvents] = useState<DeploymentStreamEvent[]>([]);
  const [streamState, setStreamState] = useState<StreamConnectionState>('idle');

  const workflowId = provisionResult?.workflow.id ?? null;

  useEffect(() => {
    if (!provisionResult) {
      setStreamEvents([]);
      setStreamState('idle');
      return;
    }

    setStreamEvents([
      {
        workflow_id: provisionResult.workflow.id,
        stage: 'workflow_submitted',
        status: provisionResult.workflow.status,
        message: `Deployment workflow ${provisionResult.workflow.id} queued for ${provisionResult.app.name}`,
        timestamp: provisionResult.workflow.created_at,
      },
    ]);
  }, [provisionResult]);

  useEffect(() => {
    if (!workflowId) return;
    if (typeof EventSource === 'undefined') {
      setStreamState('completed');
      return;
    }

    setStreamState('connecting');
    const url = api.observability.buildDeploymentStreamUrl(workflowId);
    const es = new EventSource(url, { withCredentials: true });

    const handlePayload = (raw: string) => {
      try {
        const parsed = JSON.parse(raw) as DeploymentStreamEvent;
        setStreamState('streaming');
        setStreamEvents((prev) => [...prev, parsed]);
        if (
          parsed.done ||
          TERMINAL_STATUSES.has(String(parsed.status).toUpperCase())
        ) {
          setStreamState('completed');
          es.close();
        }
      } catch {
        setStreamEvents((prev) => [
          ...prev,
          {
            workflow_id: workflowId,
            stage: 'log',
            status: 'RUNNING',
            message: raw,
          },
        ]);
      }
    };

    es.onopen = () => {
      setStreamState('streaming');
    };

    es.onmessage = (event) => {
      handlePayload(String(event.data));
    };

    const onNamedStage = (event: Event) => {
      if ('data' in event) {
        handlePayload(String((event as MessageEvent).data));
      }
    };
    es.addEventListener('progress', onNamedStage);
    es.addEventListener('stage', onNamedStage);
    es.addEventListener('status', onNamedStage);

    es.onerror = () => {
      setStreamState((prev) => (prev === 'completed' ? prev : 'error'));
      es.close();
    };

    return () => {
      es.removeEventListener('progress', onNamedStage);
      es.removeEventListener('stage', onNamedStage);
      es.removeEventListener('status', onNamedStage);
      es.close();
    };
  }, [workflowId]);

  return { streamEvents, streamState };
}
