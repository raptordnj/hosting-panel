import { useState, type FormEvent, type KeyboardEvent } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Clock,
  History,
  Pencil,
  Play,
  Plus,
  RefreshCw,
  ShieldAlert,
  Terminal,
  Trash2,
  X,
} from 'lucide-react';
import { useApiMutation } from '../../lib/queryClient';
import { ErrorBanner } from '../../components/ErrorBanner';
import {
  Button,
  Card,
  CardContent,
  CardHeader,
  Drawer,
  EmptyState,
  SkeletonTable,
  useToast,
} from '../../components/ui';
import {
  cronApi,
  cronQueryKeys,
  type CreateCronJobRequest,
  type CronJob,
  type CronRun,
  type UpdateCronJobRequest,
} from './cronApi';

export interface CronJobsViewProps {
  appId: string;
}

export interface SchedulePreset {
  id: 'every5m' | 'hourly' | 'daily02' | 'weekly' | 'custom';
  label: string;
  schedule: string;
  description: string;
}

export const SCHEDULE_PRESETS: readonly SchedulePreset[] = [
  {
    id: 'every5m',
    label: 'Every 5 min',
    schedule: '*/5 * * * *',
    description: 'Runs every 5 minutes',
  },
  {
    id: 'hourly',
    label: 'Hourly',
    schedule: '0 * * * *',
    description: 'Runs at minute 0 of every hour',
  },
  {
    id: 'daily02',
    label: 'Daily 02:00',
    schedule: '0 2 * * *',
    description: 'Runs daily at 02:00 UTC',
  },
  {
    id: 'weekly',
    label: 'Weekly',
    schedule: '0 3 * * 0',
    description: 'Runs weekly on Sunday at 03:00 UTC',
  },
  {
    id: 'custom',
    label: 'Custom',
    schedule: '',
    description: 'Custom 5-field cron, @macro, or systemd OnCalendar',
  },
];

const FORBIDDEN_SHELLS = new Set([
  'sh',
  'bash',
  'rbash',
  'dash',
  'ash',
  'zsh',
  'ksh',
  'mksh',
  'csh',
  'tcsh',
  'fish',
  'cmd',
  'cmd.exe',
  'powershell',
  'pwsh',
]);

const DOW_LABELS: Record<string, string> = {
  '0': 'Sunday',
  '7': 'Sunday',
  '1': 'Monday',
  '2': 'Tuesday',
  '3': 'Wednesday',
  '4': 'Thursday',
  '5': 'Friday',
  '6': 'Saturday',
  SUN: 'Sunday',
  MON: 'Monday',
  TUE: 'Tuesday',
  WED: 'Wednesday',
  THU: 'Thursday',
  FRI: 'Friday',
  SAT: 'Saturday',
};

function pad2(n: string | number): string {
  return String(n).padStart(2, '0');
}

export function describeSchedule(raw: string): string {
  const s = raw.trim();
  if (!s) return 'Enter a schedule expression';

  const preset = SCHEDULE_PRESETS.find((p) => p.id !== 'custom' && p.schedule === s);
  if (preset) return preset.description;

  const lower = s.toLowerCase();
  if (lower === '@minutely' || lower === 'minutely') return 'Runs every minute';
  if (lower === '@hourly' || lower === 'hourly') return 'Runs every hour';
  if (lower === '@daily' || lower === '@midnight' || lower === 'daily') {
    return 'Runs daily at 00:00 UTC';
  }
  if (lower === '@weekly' || lower === 'weekly') return 'Runs weekly on Sunday at 00:00 UTC';
  if (lower === '@monthly' || lower === 'monthly') return 'Runs on the 1st of every month at 00:00 UTC';
  if (lower === '@yearly' || lower === '@annually' || lower === 'yearly' || lower === 'annually') {
    return 'Runs once a year on Jan 1 at 00:00 UTC';
  }
  if (lower.startsWith('calendar:') || s.includes('*-') || s.includes(':')) {
    return `systemd OnCalendar (${s.replace(/^calendar:/i, '').trim()})`;
  }

  const fields = s.split(/\s+/);
  if (fields.length === 5) {
    const [min, hour, dom, mon, dow] = fields;
    if (min === '*' && hour === '*' && dom === '*' && mon === '*' && dow === '*') {
      return 'Runs every minute';
    }
    if (min.startsWith('*/') && hour === '*' && dom === '*' && mon === '*' && dow === '*') {
      const step = Number(min.slice(2));
      if (Number.isFinite(step) && step > 0) {
        return `Runs every ${step} minute${step === 1 ? '' : 's'}`;
      }
    }
    if (/^\d+$/.test(min) && hour.startsWith('*/') && dom === '*' && mon === '*' && dow === '*') {
      const step = Number(hour.slice(2));
      if (Number.isFinite(step) && step > 0) {
        return `Runs every ${step} hour${step === 1 ? '' : 's'} at :${pad2(min)}`;
      }
    }
    if (/^\d+$/.test(min) && hour === '*' && dom === '*' && mon === '*' && dow === '*') {
      return `Runs hourly at minute ${pad2(min)}`;
    }
    if (/^\d+$/.test(min) && /^\d+$/.test(hour) && dom === '*' && mon === '*') {
      if (dow === '*') {
        return `Runs daily at ${pad2(hour)}:${pad2(min)} UTC`;
      }
      const dayName = DOW_LABELS[dow.toUpperCase()];
      if (dayName) {
        return `Runs weekly on ${dayName} at ${pad2(hour)}:${pad2(min)} UTC`;
      }
    }
    if (/^\d+$/.test(min) && /^\d+$/.test(hour) && /^\d+$/.test(dom) && mon === '*' && dow === '*') {
      return `Runs monthly on day ${dom} at ${pad2(hour)}:${pad2(min)} UTC`;
    }
    return `Cron schedule (${s})`;
  }

  return `Custom schedule (${s})`;
}

function detectPresetId(schedule: string): SchedulePreset['id'] {
  const matched = SCHEDULE_PRESETS.find(
    (p) => p.id !== 'custom' && p.schedule === schedule.trim(),
  );
  return matched ? matched.id : 'custom';
}

function formatDuration(startedAt: string, finishedAt?: string): string {
  if (!finishedAt) return 'Running…';
  const start = Date.parse(startedAt);
  const end = Date.parse(finishedAt);
  if (Number.isNaN(start) || Number.isNaN(end) || end < start) return '—';
  const diffMs = end - start;
  if (diffMs < 1000) return `${diffMs}ms`;
  const secs = diffMs / 1000;
  if (secs < 60) return `${secs.toFixed(1)}s`;
  const mins = Math.floor(secs / 60);
  const remSecs = Math.round(secs % 60);
  return `${mins}m ${remSecs}s`;
}

function formatTimestamp(iso?: string): string {
  if (!iso) return 'Never';
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return iso;
  return new Date(ms).toLocaleString();
}

function ExitCodeBadge({ code }: { code?: number }) {
  if (code === undefined || code === null) {
    return (
      <span className="inline-flex items-center rounded-full border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-slate-400">
        No runs
      </span>
    );
  }
  const ok = code === 0;
  return (
    <span
      className={`hp-num inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-mono text-[11px] font-medium ${
        ok
          ? 'border-emerald-500/35 bg-emerald-500/12 text-emerald-300'
          : 'border-rose-500/40 bg-rose-500/15 text-rose-300'
      }`}
    >
      <span className="h-1.5 w-1.5 rounded-full bg-current" aria-hidden="true" />
      Exit {code}
    </span>
  );
}

export function CronJobsView({ appId }: CronJobsViewProps) {
  const toast = useToast();
  const queryClient = useQueryClient();

  // Create / Edit Drawer state
  const [editorOpen, setEditorOpen] = useState(false);
  const [editingJob, setEditingJob] = useState<CronJob | null>(null);
  const [jobName, setJobName] = useState('');
  const [selectedPreset, setSelectedPreset] = useState<SchedulePreset['id']>('every5m');
  const [schedule, setSchedule] = useState('*/5 * * * *');
  const [binaryPath, setBinaryPath] = useState('/usr/bin/php');
  const [args, setArgs] = useState<string[]>([]);
  const [newArg, setNewArg] = useState('');
  const [timeoutSeconds, setTimeoutSeconds] = useState('300');
  const [enabled, setEnabled] = useState(true);
  const [formError, setFormError] = useState<string | null>(null);

  // History Drawer state
  const [historyJob, setHistoryJob] = useState<CronJob | null>(null);
  const [selectedRunId, setSelectedRunId] = useState<string | null>(null);

  const [actionError, setActionError] = useState<unknown>(null);

  const jobsQuery = useQuery({
    queryKey: cronQueryKeys.jobs(appId),
    queryFn: () => cronApi.listJobs(appId),
  });

  const runsQuery = useQuery({
    queryKey: cronQueryKeys.runs(appId, historyJob?.id ?? ''),
    queryFn: () => cronApi.listRuns(appId, historyJob!.id, 50),
    enabled: Boolean(historyJob),
    staleTime: 0,
    gcTime: 0,
  });

  const createMutation = useApiMutation({
    mutationFn: (req: CreateCronJobRequest) => cronApi.createJob(appId, req),
    invalidateKeys: [cronQueryKeys.jobs(appId)],
    onSuccess: (created) => {
      setFormError(null);
      setActionError(null);
      setEditorOpen(false);
      toast.success('Cron job created', `${created.name} scheduled via systemd.timer.`);
    },
    onError: (err) => {
      setFormError(err.detail || err.message);
    },
  });

  const updateMutation = useApiMutation({
    mutationFn: ({ jobId, req }: { jobId: string; req: UpdateCronJobRequest }) =>
      cronApi.updateJob(appId, jobId, req),
    invalidateKeys: [cronQueryKeys.jobs(appId)],
    onSuccess: (updated) => {
      setFormError(null);
      setActionError(null);
      setEditorOpen(false);
      setEditingJob(null);
      toast.success('Cron job updated', `${updated.name} saved.`);
    },
    onError: (err) => {
      setFormError(err.detail || err.message);
    },
  });

  const toggleEnabledMutation = useApiMutation({
    mutationFn: ({ jobId, nextEnabled }: { jobId: string; nextEnabled: boolean }) =>
      cronApi.updateJob(appId, jobId, { enabled: nextEnabled }),
    invalidateKeys: [cronQueryKeys.jobs(appId)],
    onSuccess: (updated) => {
      setActionError(null);
      toast.info(
        updated.enabled ? 'Cron job enabled' : 'Cron job paused',
        updated.name,
      );
    },
    onError: (err) => {
      setActionError(err);
      toast.error('Failed to update cron job', err.detail || err.message);
    },
  });

  const deleteMutation = useApiMutation({
    mutationFn: (jobId: string) => cronApi.deleteJob(appId, jobId),
    invalidateKeys: [cronQueryKeys.jobs(appId)],
    onSuccess: () => {
      setActionError(null);
      toast.success('Cron job deleted');
    },
    onError: (err) => {
      setActionError(err);
      toast.error('Failed to delete cron job', err.detail || err.message);
    },
  });

  const runNowMutation = useApiMutation({
    mutationFn: (jobId: string) => cronApi.runJobNow(appId, jobId),
    invalidateKeys: (_run, jobId) => [
      cronQueryKeys.jobs(appId),
      cronQueryKeys.runs(appId, jobId),
    ],
    onSuccess: (run: CronRun) => {
      setActionError(null);
      if (historyJob && historyJob.id === run.job_id) {
        setSelectedRunId(run.id);
      }
      const exitLabel = run.exit_code !== undefined ? `Exit ${run.exit_code}` : 'Completed';
      if (run.exit_code === 0 || run.exit_code === undefined) {
        toast.success('Cron job executed', `${exitLabel} (triggered by ${run.triggered_by})`);
      } else {
        toast.warning('Cron job exited with error', `${exitLabel} — inspect run logs.`);
      }
    },
    onError: (err) => {
      setActionError(err);
      toast.error('Manual run failed', err.detail || err.message);
    },
  });

  function openCreateDrawer() {
    setEditingJob(null);
    setFormError(null);
    setJobName('');
    setSelectedPreset('every5m');
    setSchedule('*/5 * * * *');
    setBinaryPath('/usr/bin/php');
    setArgs([]);
    setNewArg('');
    setTimeoutSeconds('300');
    setEnabled(true);
    setEditorOpen(true);
  }

  function openEditDrawer(job: CronJob) {
    setEditingJob(job);
    setFormError(null);
    setJobName(job.name);
    setSelectedPreset(detectPresetId(job.schedule));
    setSchedule(job.schedule);
    setBinaryPath(job.command_argv[0] ?? '');
    setArgs(job.command_argv.slice(1));
    setNewArg('');
    setTimeoutSeconds(String(job.timeout_seconds || 300));
    setEnabled(job.enabled);
    setEditorOpen(true);
  }

  function openHistoryDrawer(job: CronJob) {
    setHistoryJob(job);
    setSelectedRunId(null);
    void queryClient.invalidateQueries({ queryKey: cronQueryKeys.runs(appId, job.id) });
  }

  function handleSelectPreset(preset: SchedulePreset) {
    setSelectedPreset(preset.id);
    if (preset.id !== 'custom') {
      setSchedule(preset.schedule);
    }
  }

  function handleAddArg() {
    const trimmed = newArg.trim();
    if (!trimmed) return;
    setArgs((prev) => [...prev, trimmed]);
    setNewArg('');
  }

  function handleArgKeyDown(e: KeyboardEvent<HTMLInputElement>) {
    if (e.key === 'Enter') {
      e.preventDefault();
      handleAddArg();
    }
  }

  function handleUpdateArg(index: number, value: string) {
    setArgs((prev) => prev.map((item, i) => (i === index ? value : item)));
  }

  function handleRemoveArg(index: number) {
    setArgs((prev) => prev.filter((_, i) => i !== index));
  }

  function handleEditorSubmit(e: FormEvent) {
    e.preventDefault();
    setFormError(null);

    const cleanName = jobName.trim();
    const cleanSchedule = schedule.trim();
    const cleanBinary = binaryPath.trim();

    if (!cleanName) {
      setFormError('Job name is required.');
      return;
    }
    if (!cleanSchedule) {
      setFormError('Schedule expression is required.');
      return;
    }
    if (!cleanBinary || !cleanBinary.startsWith('/')) {
      setFormError('Executable binary must be an absolute path starting with "/".');
      return;
    }

    const baseBin = cleanBinary.split('/').pop()?.toLowerCase() ?? '';
    if (FORBIDDEN_SHELLS.has(baseBin)) {
      setFormError(
        `Shell binary "${baseBin}" is forbidden. Specify the target executable directly without a shell wrapper.`,
      );
      return;
    }

    const parsedTimeout = Number.parseInt(timeoutSeconds.trim(), 10);
    if (!Number.isFinite(parsedTimeout) || parsedTimeout < 1 || parsedTimeout > 86400) {
      setFormError('Timeout must be between 1 and 86,400 seconds.');
      return;
    }

    const finalArgs = [...args.map((a) => a.trim()).filter((a) => a !== '')];
    if (newArg.trim()) {
      finalArgs.push(newArg.trim());
    }
    const commandArgv = [cleanBinary, ...finalArgs];

    if (editingJob) {
      updateMutation.mutate({
        jobId: editingJob.id,
        req: {
          name: cleanName,
          schedule: cleanSchedule,
          command_argv: commandArgv,
          timeout_seconds: parsedTimeout,
          enabled,
        },
      });
    } else {
      createMutation.mutate({
        name: cleanName,
        schedule: cleanSchedule,
        command_argv: commandArgv,
        timeout_seconds: parsedTimeout,
        enabled,
      });
    }
  }

  const jobs = jobsQuery.data ?? [];
  const runs = runsQuery.data ?? [];
  const activeRun =
    runs.find((r) => r.id === selectedRunId) ?? (runs.length > 0 ? runs[0] : null);

  const previewArgv = [
    binaryPath.trim() || '/path/to/binary',
    ...args.filter((a) => a.trim() !== ''),
    ...(newArg.trim() ? [newArg.trim()] : []),
  ];

  const isSaving = createMutation.isPending || updateMutation.isPending;

  return (
    <div className="space-y-6">
      {actionError ? (
        <ErrorBanner error={actionError} onDismiss={() => setActionError(null)} />
      ) : null}

      <Card>
        <CardHeader
          icon={<Clock className="h-4 w-4 text-sky-400" aria-hidden="true" />}
          title="Scheduled Cron Jobs"
          description="Shell-free systemd.timer jobs executed directly as argv arrays under isolated app_<short_id> credentials."
          badge={
            <span className="hp-num rounded-full border border-slate-700/80 bg-slate-950/70 px-2 py-0.5 font-mono text-[11px] text-slate-300">
              {jobs.length}
            </span>
          }
          actions={
            <Button
              variant="primary"
              size="sm"
              onClick={openCreateDrawer}
              leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
            >
              New Cron Job
            </Button>
          }
        />

        <CardContent>
          {jobsQuery.isError ? (
            <ErrorBanner error={jobsQuery.error} title="Failed to load cron jobs" />
          ) : jobsQuery.isLoading ? (
            <SkeletonTable rows={3} />
          ) : jobs.length === 0 ? (
            <EmptyState
              icon={<Clock className="h-5 w-5" aria-hidden="true" />}
              title="No scheduled cron jobs"
              description="Create a hardened systemd.timer job with explicit binary and argv arguments — no shell interpolation."
              action={
                <Button
                  variant="primary"
                  size="sm"
                  onClick={openCreateDrawer}
                  leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
                >
                  New Cron Job
                </Button>
              }
            />
          ) : (
            <div className="overflow-x-auto rounded-xl border border-slate-800/90 bg-slate-950/60">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
                    <th className="px-3.5 py-2.5">Job</th>
                    <th className="px-3.5 py-2.5">Schedule</th>
                    <th className="px-3.5 py-2.5">Command (argv)</th>
                    <th className="px-3.5 py-2.5">Enabled</th>
                    <th className="px-3.5 py-2.5">Last Run</th>
                    <th className="px-3.5 py-2.5 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {jobs.map((job) => {
                    const isRunningNow =
                      runNowMutation.isPending && runNowMutation.variables === job.id;
                    const isDeleting =
                      deleteMutation.isPending && deleteMutation.variables === job.id;
                    const isToggling =
                      toggleEnabledMutation.isPending &&
                      toggleEnabledMutation.variables?.jobId === job.id;

                    return (
                      <tr key={job.id} className="hover:bg-slate-800/30">
                        <td className="px-3.5 py-3">
                          <div className="font-semibold text-slate-100">{job.name}</div>
                          <div className="hp-num mt-0.5 font-mono text-[10px] text-slate-500">
                            Timeout {job.timeout_seconds}s
                          </div>
                        </td>
                        <td className="px-3.5 py-3">
                          <span className="inline-flex items-center rounded-md border border-sky-500/30 bg-sky-500/10 px-2 py-0.5 font-mono text-[11px] text-sky-200">
                            {job.schedule}
                          </span>
                          <div className="mt-1 text-[11px] text-slate-400">
                            {describeSchedule(job.schedule)}
                          </div>
                        </td>
                        <td className="px-3.5 py-3">
                          <div className="inline-flex max-w-xs flex-wrap items-center gap-1 rounded-lg border border-slate-800 bg-slate-900/90 px-2 py-1 font-mono text-[11px] text-slate-200">
                            <Terminal className="h-3 w-3 shrink-0 text-amber-400" aria-hidden="true" />
                            <span className="break-all">
                              {job.command_argv.join(' ')}
                            </span>
                          </div>
                        </td>
                        <td className="px-3.5 py-3">
                          <button
                            type="button"
                            role="switch"
                            aria-checked={job.enabled}
                            aria-label={`Toggle ${job.name}`}
                            disabled={isToggling}
                            onClick={() =>
                              toggleEnabledMutation.mutate({
                                jobId: job.id,
                                nextEnabled: !job.enabled,
                              })
                            }
                            className={`relative inline-flex h-5 w-9 cursor-pointer items-center rounded-full border transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-400/50 disabled:opacity-50 ${
                              job.enabled
                                ? 'border-emerald-400/60 bg-emerald-500'
                                : 'border-slate-700 bg-slate-800'
                            }`}
                          >
                            <span
                              className={`inline-block h-3.5 w-3.5 rounded-full bg-white shadow transition-transform ${
                                job.enabled ? 'translate-x-4' : 'translate-x-0.5'
                              }`}
                            />
                          </button>
                        </td>
                        <td className="px-3.5 py-3">
                          <div className="flex flex-col items-start gap-1">
                            <ExitCodeBadge code={job.last_exit_code} />
                            <span className="text-[11px] text-slate-400">
                              {formatTimestamp(job.last_run_at)}
                            </span>
                          </div>
                        </td>
                        <td className="px-3.5 py-3">
                          <div className="flex flex-wrap items-center justify-end gap-1.5">
                            <Button
                              variant="success"
                              size="xs"
                              loading={isRunningNow}
                              aria-label={`Run ${job.name} now`}
                              onClick={() => runNowMutation.mutate(job.id)}
                              leftIcon={<Play className="h-3 w-3" aria-hidden="true" />}
                            >
                              Run Now
                            </Button>
                            <Button
                              variant="secondary"
                              size="xs"
                              aria-label={`History for ${job.name}`}
                              onClick={() => openHistoryDrawer(job)}
                              leftIcon={<History className="h-3 w-3" aria-hidden="true" />}
                            >
                              History/Logs
                            </Button>
                            <Button
                              variant="ghost"
                              size="xs"
                              aria-label={`Edit ${job.name}`}
                              onClick={() => openEditDrawer(job)}
                              leftIcon={<Pencil className="h-3 w-3" aria-hidden="true" />}
                            >
                              Edit
                            </Button>
                            <Button
                              variant="danger"
                              size="xs"
                              loading={isDeleting}
                              aria-label={`Delete ${job.name}`}
                              onClick={() => deleteMutation.mutate(job.id)}
                              leftIcon={<Trash2 className="h-3 w-3" aria-hidden="true" />}
                            >
                              Delete
                            </Button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>

      {/* Create / Edit Cron Job Slide-Over Drawer */}
      <Drawer
        open={editorOpen}
        onClose={() => setEditorOpen(false)}
        title={editingJob ? `Edit Cron Job — ${editingJob.name}` : 'Create Cron Job'}
        description="Configure a shell-free systemd.timer schedule and strict argv command."
        widthClassName="max-w-xl"
        footer={
          <>
            <Button
              variant="ghost"
              size="sm"
              onClick={() => setEditorOpen(false)}
              disabled={isSaving}
            >
              Cancel
            </Button>
            <Button
              variant="primary"
              size="sm"
              type="submit"
              form="cron-job-editor-form"
              loading={isSaving}
            >
              {editingJob ? 'Save Changes' : 'Create Cron Job'}
            </Button>
          </>
        }
      >
        <form id="cron-job-editor-form" onSubmit={handleEditorSubmit} className="space-y-5">
          {formError && <ErrorBanner error={formError} title="Cron Job Validation Error" />}

          {/* Shell-free systemd.timer security note */}
          <div className="flex items-start gap-2.5 rounded-xl border border-sky-500/30 bg-sky-950/25 p-3.5 text-xs text-sky-100">
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-sky-400" aria-hidden="true" />
            <div className="space-y-1">
              <div className="font-semibold text-sky-200">
                Shell-Free <code className="font-mono">systemd.timer</code> Execution
              </div>
              <p className="text-[11px] leading-relaxed text-sky-200/80">
                Jobs execute directly via <code className="font-mono">execve</code> under the
                isolated <code className="font-mono">app_&lt;short_id&gt;</code> Linux user with
                no <code className="font-mono">/bin/sh -c</code> wrapper. Provide an absolute
                executable path and discrete argv arguments.
              </p>
            </div>
          </div>

          {/* Job Name */}
          <div>
            <label
              htmlFor="cron-job-name"
              className="mb-1.5 block text-xs font-medium text-slate-300"
            >
              Job Name <span className="text-rose-400">*</span>
            </label>
            <input
              id="cron-job-name"
              type="text"
              required
              value={jobName}
              onChange={(e) => setJobName(e.target.value)}
              placeholder="Laravel Scheduler"
              className="w-full rounded-lg border border-slate-700/80 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
            />
          </div>

          {/* Quick Schedule Presets */}
          <div>
            <div className="mb-1.5 text-xs font-medium text-slate-300">Schedule Presets</div>
            <div className="flex flex-wrap gap-1.5">
              {SCHEDULE_PRESETS.map((preset) => {
                const active = selectedPreset === preset.id;
                return (
                  <button
                    key={preset.id}
                    type="button"
                    aria-pressed={active}
                    onClick={() => handleSelectPreset(preset)}
                    className={`rounded-lg border px-2.5 py-1.5 text-xs font-medium transition-colors ${
                      active
                        ? 'border-sky-500/60 bg-sky-500/15 text-sky-200'
                        : 'border-slate-700/80 bg-slate-950 text-slate-300 hover:border-slate-600 hover:text-slate-100'
                    }`}
                  >
                    {preset.label}
                  </button>
                );
              })}
            </div>

            <div className="mt-3">
              <label
                htmlFor="cron-job-schedule"
                className="mb-1.5 block text-xs font-medium text-slate-300"
              >
                Schedule Expression <span className="text-rose-400">*</span>
              </label>
              <input
                id="cron-job-schedule"
                type="text"
                required
                value={schedule}
                onChange={(e) => {
                  const val = e.target.value;
                  setSchedule(val);
                  setSelectedPreset(detectPresetId(val));
                }}
                placeholder="*/5 * * * *"
                className="w-full rounded-lg border border-slate-700/80 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
              />
              <p className="mt-1 text-[11px] text-sky-300/90">
                {describeSchedule(schedule)}
              </p>
            </div>
          </div>

          {/* Argv-Only Command Builder */}
          <div className="space-y-3 rounded-xl border border-slate-800 bg-slate-950/55 p-3.5">
            <div className="text-xs font-semibold text-slate-200">
              Command Builder (argv-only)
            </div>

            <div>
              <label
                htmlFor="cron-binary-path"
                className="mb-1.5 block text-xs font-medium text-slate-300"
              >
                Executable Binary Path <span className="text-rose-400">*</span>
              </label>
              <input
                id="cron-binary-path"
                type="text"
                required
                value={binaryPath}
                onChange={(e) => setBinaryPath(e.target.value)}
                placeholder="/usr/bin/php"
                className="w-full rounded-lg border border-slate-700/80 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
              />
              <p className="mt-1 text-[11px] text-slate-500">
                Absolute executable path (e.g., <code className="font-mono">/usr/bin/php</code>,{' '}
                <code className="font-mono">/usr/bin/node</code>,{' '}
                <code className="font-mono">/usr/bin/python3</code>). Shells like{' '}
                <code className="font-mono">sh</code>/<code className="font-mono">bash</code> are
                blocked.
              </p>
            </div>

            <div className="space-y-2">
              <div className="text-xs font-medium text-slate-300">Arguments</div>

              {args.length > 0 && (
                <div className="space-y-1.5">
                  {args.map((arg, idx) => (
                    <div key={idx} className="flex items-center gap-2">
                      <span className="hp-num w-10 shrink-0 text-right font-mono text-[11px] text-slate-500">
                        [{idx + 1}]
                      </span>
                      <input
                        type="text"
                        aria-label={`Argument ${idx + 1}`}
                        value={arg}
                        onChange={(e) => handleUpdateArg(idx, e.target.value)}
                        className="flex-1 rounded-lg border border-slate-700/80 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
                      />
                      <button
                        type="button"
                        aria-label={`Remove argument ${idx + 1}`}
                        onClick={() => handleRemoveArg(idx)}
                        className="rounded-md p-1.5 text-slate-400 transition-colors hover:bg-slate-800 hover:text-rose-300"
                      >
                        <X className="h-3.5 w-3.5" aria-hidden="true" />
                      </button>
                    </div>
                  ))}
                </div>
              )}

              <div className="flex items-center gap-2">
                <label htmlFor="cron-new-arg" className="sr-only">
                  Add Argument
                </label>
                <input
                  id="cron-new-arg"
                  type="text"
                  value={newArg}
                  onChange={(e) => setNewArg(e.target.value)}
                  onKeyDown={handleArgKeyDown}
                  placeholder="Add argument token (e.g. artisan, schedule:run)"
                  className="flex-1 rounded-lg border border-slate-700/80 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
                />
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={handleAddArg}
                  leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
                >
                  Add Arg
                </Button>
              </div>
            </div>

            <div className="rounded-lg border border-slate-800/90 bg-slate-900/80 p-2.5">
              <div className="text-[10px] uppercase tracking-wider text-slate-500">
                Compiled argv preview
              </div>
              <div className="mt-1 break-all font-mono text-[11px] text-emerald-300">
                {JSON.stringify(previewArgv)}
              </div>
            </div>
          </div>

          {/* Timeout & Enabled */}
          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label
                htmlFor="cron-timeout-seconds"
                className="mb-1.5 block text-xs font-medium text-slate-300"
              >
                Timeout (seconds)
              </label>
              <input
                id="cron-timeout-seconds"
                type="number"
                min={1}
                max={86400}
                value={timeoutSeconds}
                onChange={(e) => setTimeoutSeconds(e.target.value)}
                className="hp-num w-full rounded-lg border border-slate-700/80 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
              />
              <p className="mt-1 text-[11px] text-slate-500">1–86,400 seconds (default 300s)</p>
            </div>

            <div className="flex items-center pt-5">
              <label className="flex cursor-pointer items-center gap-2.5 text-xs text-slate-200">
                <input
                  type="checkbox"
                  checked={enabled}
                  onChange={(e) => setEnabled(e.target.checked)}
                  className="h-4 w-4 rounded border-slate-600 bg-slate-900 text-sky-500 focus:ring-sky-500/40"
                />
                <span>Enable systemd.timer immediately</span>
              </label>
            </div>
          </div>
        </form>
      </Drawer>

      {/* Run History & Logs Slide-Over Drawer */}
      <Drawer
        open={Boolean(historyJob)}
        onClose={() => setHistoryJob(null)}
        title={historyJob ? `Run History — ${historyJob.name}` : 'Run History'}
        description={
          historyJob
            ? `Live execution history for ${historyJob.command_argv.join(' ')} (strict no-store).`
            : undefined
        }
        widthClassName="max-w-2xl"
        footer={
          historyJob ? (
            <>
              <Button
                variant="secondary"
                size="sm"
                loading={runsQuery.isFetching}
                onClick={() =>
                  void queryClient.invalidateQueries({
                    queryKey: cronQueryKeys.runs(appId, historyJob.id),
                  })
                }
                leftIcon={<RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}
              >
                Refresh
              </Button>
              <Button
                variant="success"
                size="sm"
                loading={runNowMutation.isPending && runNowMutation.variables === historyJob.id}
                onClick={() => runNowMutation.mutate(historyJob.id)}
                leftIcon={<Play className="h-3.5 w-3.5" aria-hidden="true" />}
              >
                Run Now
              </Button>
            </>
          ) : undefined
        }
      >
        {runsQuery.isError ? (
          <ErrorBanner error={runsQuery.error} title="Failed to load cron run history" />
        ) : runsQuery.isLoading ? (
          <SkeletonTable rows={4} />
        ) : runs.length === 0 ? (
          <EmptyState
            icon={<History className="h-5 w-5" aria-hidden="true" />}
            title="No execution runs yet"
            description="Trigger a manual Run Now or wait for the next scheduled timer tick to inspect stdout/stderr output."
          />
        ) : (
          <div className="space-y-4">
            <div className="overflow-hidden rounded-xl border border-slate-800/90 bg-slate-950/60">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
                    <th className="px-3 py-2">Started</th>
                    <th className="px-3 py-2">Exit Code</th>
                    <th className="px-3 py-2">Duration</th>
                    <th className="px-3 py-2">Triggered By</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {runs.map((run) => {
                    const isSelected = activeRun?.id === run.id;
                    return (
                      <tr
                        key={run.id}
                        onClick={() => setSelectedRunId(run.id)}
                        className={`cursor-pointer transition-colors ${
                          isSelected ? 'bg-sky-500/12' : 'hover:bg-slate-800/35'
                        }`}
                      >
                        <td className="px-3 py-2.5 font-mono text-[11px] text-slate-200">
                          {formatTimestamp(run.started_at)}
                        </td>
                        <td className="px-3 py-2.5">
                          <ExitCodeBadge code={run.exit_code} />
                        </td>
                        <td className="hp-num px-3 py-2.5 font-mono text-[11px] text-slate-300">
                          {formatDuration(run.started_at, run.finished_at)}
                        </td>
                        <td className="px-3 py-2.5">
                          <span className="inline-flex items-center rounded-md border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-slate-300">
                            {run.triggered_by}
                          </span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {activeRun && (
              <div className="space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <div className="flex items-center gap-2 font-semibold text-slate-200">
                    <Terminal className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
                    <span>Stdout / Stderr Output</span>
                  </div>
                  <span className="font-mono text-[11px] text-slate-400">
                    Run {activeRun.id} · {formatDuration(activeRun.started_at, activeRun.finished_at)}
                  </span>
                </div>
                <pre
                  data-testid="cron-run-output"
                  className="max-h-80 overflow-auto rounded-xl border border-slate-800 bg-slate-950 p-3.5 font-mono text-xs leading-relaxed text-slate-200 whitespace-pre-wrap"
                >
                  {activeRun.output ? activeRun.output : '(no output captured)'}
                </pre>
              </div>
            )}
          </div>
        )}
      </Drawer>
    </div>
  );
}
