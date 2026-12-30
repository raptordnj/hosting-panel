import { apiRequest } from '../../lib/api';

export interface CronJob {
  id: string;
  app_id: string;
  name: string;
  schedule: string;
  command_argv: string[];
  enabled: boolean;
  timeout_seconds: number;
  last_run_at?: string;
  last_exit_code?: number;
  last_output_tail?: string;
  created_at: string;
  updated_at: string;
}

export interface CronRun {
  id: string;
  job_id: string;
  app_id: string;
  started_at: string;
  finished_at?: string;
  exit_code?: number;
  output: string;
  triggered_by: string;
}

export interface CreateCronJobRequest {
  name: string;
  schedule: string;
  command_argv: string[];
  enabled?: boolean;
  timeout_seconds?: number;
}

export interface UpdateCronJobRequest {
  name?: string;
  schedule?: string;
  command_argv?: string[];
  enabled?: boolean;
  timeout_seconds?: number;
}

function enc(segment: string): string {
  return encodeURIComponent(segment);
}

/**
 * TanStack Query keys aligned with backend cron:app:v1:{appId}.
 * Live run history (`runs`) is always strict no-store.
 */
export const cronQueryKeys = {
  jobs: (appId: string) => ['cron', appId, 'jobs'] as const,
  runs: (appId: string, jobId: string) => ['cron', appId, 'runs', jobId] as const,
} as const;

export const cronApi = {
  async listJobs(appId: string): Promise<CronJob[]> {
    const res = await apiRequest<CronJob[] | { items?: CronJob[] }>(
      `/api/v1/apps/${enc(appId)}/cron`,
    );
    return Array.isArray(res) ? res : (res?.items ?? []);
  },

  createJob(appId: string, req: CreateCronJobRequest): Promise<CronJob> {
    return apiRequest<CronJob>(`/api/v1/apps/${enc(appId)}/cron`, {
      method: 'POST',
      body: req,
    });
  },

  updateJob(
    appId: string,
    jobId: string,
    req: UpdateCronJobRequest,
  ): Promise<CronJob> {
    return apiRequest<CronJob>(`/api/v1/apps/${enc(appId)}/cron/${enc(jobId)}`, {
      method: 'PATCH',
      body: req,
    });
  },

  deleteJob(appId: string, jobId: string): Promise<void> {
    return apiRequest<void>(`/api/v1/apps/${enc(appId)}/cron/${enc(jobId)}`, {
      method: 'DELETE',
    });
  },

  runJobNow(appId: string, jobId: string): Promise<CronRun> {
    return apiRequest<CronRun>(
      `/api/v1/apps/${enc(appId)}/cron/${enc(jobId)}/run`,
      {
        method: 'POST',
        noStore: true,
      },
    );
  },

  async listRuns(
    appId: string,
    jobId: string,
    limit = 50,
  ): Promise<CronRun[]> {
    const q = limit ? `?limit=${encodeURIComponent(String(limit))}` : '';
    const res = await apiRequest<CronRun[] | { items?: CronRun[] }>(
      `/api/v1/apps/${enc(appId)}/cron/${enc(jobId)}/runs${q}`,
      {
        method: 'GET',
        noStore: true,
      },
    );
    return Array.isArray(res) ? res : (res?.items ?? []);
  },
};
