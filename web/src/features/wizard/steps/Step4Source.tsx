import {
  Archive,
  Binary,
  FolderOpen,
  GitBranch,
  Info,
} from 'lucide-react';
import type { GitAuthMethod, SourceType, WizardDraft, WizardVisibility } from '../wizardTypes';

interface Step4SourceProps {
  draft: WizardDraft;
  visibility: WizardVisibility;
  onChange: (patch: Partial<WizardDraft>) => void;
}

interface SourceOption {
  id: SourceType;
  label: string;
  description: string;
  icon: typeof GitBranch;
}

export function Step4Source({ draft, visibility, onChange }: Step4SourceProps) {
  if (!visibility.supportsSourceStep) {
    return (
      <div className="flex items-start gap-3 rounded-xl border border-sky-500/30 bg-sky-950/20 p-5">
        <Info className="mt-0.5 h-5 w-5 shrink-0 text-sky-400" aria-hidden="true" />
        <div className="space-y-1">
          <h3 className="font-semibold text-slate-100">
            No Application Source Required (Reverse Proxy)
          </h3>
          <p className="text-sm text-slate-300">
            Reverse Proxy workloads forward requests directly to configured upstream servers. Configure upstream pools and rate limits in Step 9.
          </p>
        </div>
      </div>
    );
  }

  const options: SourceOption[] = [
    {
      id: 'git',
      label: 'Git Repository',
      description: 'Clone pinned branch, tag, or commit SHA with optional deploy key or HTTPS PAT',
      icon: GitBranch,
    },
    {
      id: 'archive',
      label: 'Archive Upload',
      description: 'Deploy a verified .tar.gz or .zip release bundle from BlobStore',
      icon: Archive,
    },
    {
      id: 'directory',
      label: 'Existing Directory',
      description: 'Adopt an existing code directory staged on the host filesystem',
      icon: FolderOpen,
    },
    ...(visibility.supportsBinarySource
      ? [
          {
            id: 'binary' as const,
            label:
              draft.providerId === 'go'
                ? 'Precompiled Native Binary (Zero-Toolchain)'
                : 'Self-Contained Binary (SCD)',
            description:
              draft.providerId === 'go'
                ? 'Deploy a static ELF binary directly with SHA-256 verification and zero Go toolchain on the runtime node'
                : 'Deploy a self-contained ASP.NET Core native publish artifact without host .NET runtime dependencies',
            icon: Binary,
          },
        ]
      : []),
  ];

  const handleSelectSource = (sourceType: SourceType) => {
    onChange({
      sourceType,
      ...(sourceType === 'binary'
        ? { skipRuntimeCheck: true, useSplitBuildNode: false, buildNodeId: '' }
        : {
            skipRuntimeCheck:
              draft.providerId === 'static' || draft.providerId === 'proxy',
          }),
    });
  };

  return (
    <div className="space-y-6">
      <div
        role="radiogroup"
        aria-label="Source Type"
        className="grid gap-3 sm:grid-cols-2"
      >
        {options.map((opt) => {
          const Icon = opt.icon;
          const active = draft.sourceType === opt.id;
          return (
            <button
              key={opt.id}
              type="button"
              role="radio"
              aria-checked={active}
              data-testid={`source-option-${opt.id}`}
              onClick={() => handleSelectSource(opt.id)}
              className={`flex items-start gap-3 rounded-xl border p-4 text-left transition-all ${
                active
                  ? 'border-sky-500 bg-sky-500/10 ring-2 ring-sky-500/30'
                  : 'border-slate-800 bg-slate-900/60 hover:border-slate-700'
              }`}
            >
              <div
                className={`mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border ${
                  active
                    ? 'border-sky-400/50 bg-sky-500/20 text-sky-300'
                    : 'border-slate-700 bg-slate-800 text-slate-300'
                }`}
              >
                <Icon className="h-4 w-4" aria-hidden="true" />
              </div>
              <div className="space-y-1">
                <div className="font-semibold text-slate-100">{opt.label}</div>
                <p className="text-xs text-slate-400">{opt.description}</p>
              </div>
            </button>
          );
        })}
      </div>

      {/* Git Source Form */}
      {draft.sourceType === 'git' && (
        <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/50 p-4">
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-1.5 sm:col-span-2">
              <label
                htmlFor="wizard-git-url"
                className="block text-xs font-medium uppercase tracking-wider text-slate-400"
              >
                Git Repository URL
              </label>
              <input
                id="wizard-git-url"
                type="text"
                value={draft.gitUrl}
                onChange={(e) => onChange({ gitUrl: e.target.value.trim() })}
                placeholder="https://git.acme.example/org/app.git"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none focus:ring-2 focus:ring-sky-500/30"
              />
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor="wizard-git-ref"
                className="block text-xs font-medium uppercase tracking-wider text-slate-400"
              >
                Branch or Tag
              </label>
              <input
                id="wizard-git-ref"
                type="text"
                value={draft.gitRef}
                onChange={(e) => onChange({ gitRef: e.target.value.trim() })}
                placeholder="main"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 focus:border-sky-500 focus:outline-none focus:ring-2 focus:ring-sky-500/30"
              />
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor="wizard-git-sha"
                className="block text-xs font-medium uppercase tracking-wider text-slate-400"
              >
                Pinned Commit SHA (optional)
              </label>
              <input
                id="wizard-git-sha"
                type="text"
                value={draft.gitCommitSha}
                onChange={(e) => onChange({ gitCommitSha: e.target.value.trim() })}
                placeholder="40-char commit hash"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none focus:ring-2 focus:ring-sky-500/30"
              />
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor="wizard-git-auth"
                className="block text-xs font-medium uppercase tracking-wider text-slate-400"
              >
                Repository Authentication
              </label>
              <select
                id="wizard-git-auth"
                value={draft.gitAuthMethod}
                onChange={(e) =>
                  onChange({
                    gitAuthMethod: e.target.value as GitAuthMethod,
                    gitAuthSecret: '',
                  })
                }
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none focus:ring-2 focus:ring-sky-500/30"
              >
                <option value="none">Public / No Auth</option>
                <option value="deploy_key">SSH Deploy Key (AES-256-GCM encrypted)</option>
                <option value="https_token">HTTPS Personal Access Token</option>
              </select>
            </div>

            {draft.gitAuthMethod !== 'none' && (
              <div className="space-y-1.5">
                <label
                  htmlFor="wizard-git-secret"
                  className="block text-xs font-medium uppercase tracking-wider text-slate-400"
                >
                  {draft.gitAuthMethod === 'deploy_key'
                    ? 'Private Deploy Key'
                    : 'HTTPS Access Token'}
                </label>
                <input
                  id="wizard-git-secret"
                  type="password"
                  autoComplete="off"
                  value={draft.gitAuthSecret}
                  onChange={(e) => onChange({ gitAuthSecret: e.target.value })}
                  placeholder="Encrypted at rest via AES-256-GCM"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none focus:ring-2 focus:ring-sky-500/30"
                />
              </div>
            )}
          </div>

          <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-slate-300">
            <input
              type="checkbox"
              checked={draft.gitWebhookAutoDeploy}
              onChange={(e) =>
                onChange({ gitWebhookAutoDeploy: e.target.checked })
              }
              className="h-4 w-4 rounded border-slate-600 bg-slate-950 text-sky-500"
            />
            <span>Enable signed Git push webhook auto-deploy</span>
          </label>
        </div>
      )}

      {/* Archive Upload Form */}
      {draft.sourceType === 'archive' && (
        <div className="grid gap-4 rounded-xl border border-slate-800 bg-slate-900/50 p-4 sm:grid-cols-2">
          <div className="space-y-1.5">
            <label
              htmlFor="wizard-artifact-blob"
              className="block text-xs font-medium uppercase tracking-wider text-slate-400"
            >
              Archive Blob ID / Release Bundle
            </label>
            <input
              id="wizard-artifact-blob"
              type="text"
              value={draft.artifactBlobId}
              onChange={(e) => onChange({ artifactBlobId: e.target.value.trim() })}
              placeholder="blob_release_v1_tar_gz"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
            />
          </div>
          <div className="space-y-1.5">
            <label
              htmlFor="wizard-artifact-sha"
              className="block text-xs font-medium uppercase tracking-wider text-slate-400"
            >
              Archive SHA-256 Digest
            </label>
            <input
              id="wizard-artifact-sha"
              type="text"
              value={draft.artifactSha256}
              onChange={(e) => onChange({ artifactSha256: e.target.value.trim() })}
              placeholder="64-hex SHA-256 checksum"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
            />
          </div>
        </div>
      )}

      {/* Existing Directory Form */}
      {draft.sourceType === 'directory' && (
        <div className="space-y-1.5 rounded-xl border border-slate-800 bg-slate-900/50 p-4">
          <label
            htmlFor="wizard-existing-dir"
            className="block text-xs font-medium uppercase tracking-wider text-slate-400"
          >
            Host Source Directory Path
          </label>
          <input
            id="wizard-existing-dir"
            type="text"
            value={draft.existingDirPath}
            onChange={(e) => onChange({ existingDirPath: e.target.value.trim() })}
            placeholder="/srv/imports/my-application"
            className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
          />
          <p className="text-xs text-slate-400">
            Copied atomically into an isolated release directory with <code className="font-mono">0750</code> permissions owned by the app UID.
          </p>
        </div>
      )}

      {/* Precompiled Native Binary Form (Go zero-toolchain / .NET SCD) */}
      {draft.sourceType === 'binary' && visibility.supportsBinarySource && (
        <div className="space-y-4 rounded-xl border border-emerald-500/30 bg-emerald-950/15 p-4">
          <div className="text-xs font-semibold uppercase tracking-wider text-emerald-300">
            {draft.providerId === 'go'
              ? 'Zero-Toolchain Precompiled Go Binary (ELF + SHA-256 Verified)'
              : 'Self-Contained ASP.NET Core Native Deployment (SCD)'}
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-1.5">
              <label
                htmlFor="wizard-binary-name"
                className="block text-xs font-medium uppercase tracking-wider text-slate-400"
              >
                Executable Binary Name
              </label>
              <input
                id="wizard-binary-name"
                type="text"
                value={draft.binaryName}
                onChange={(e) => onChange({ binaryName: e.target.value.trim() })}
                placeholder={draft.providerId === 'go' ? 'api-server' : 'MyWebApp'}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 focus:border-emerald-500 focus:outline-none"
              />
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor="wizard-binary-blob"
                className="block text-xs font-medium uppercase tracking-wider text-slate-400"
              >
                Uploaded Binary Artifact ID
              </label>
              <input
                id="wizard-binary-blob"
                type="text"
                value={draft.artifactBlobId}
                onChange={(e) => onChange({ artifactBlobId: e.target.value.trim() })}
                placeholder="blob_go_binary_linux_amd64"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 focus:border-emerald-500 focus:outline-none"
              />
            </div>

            <div className="space-y-1.5 sm:col-span-2">
              <label
                htmlFor="wizard-binary-sha"
                className="block text-xs font-medium uppercase tracking-wider text-slate-400"
              >
                Binary SHA-256 Checksum
              </label>
              <input
                id="wizard-binary-sha"
                type="text"
                value={draft.artifactSha256}
                onChange={(e) => onChange({ artifactSha256: e.target.value.trim() })}
                placeholder="Expected SHA-256 verified before release activation"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 focus:border-emerald-500 focus:outline-none"
              />
            </div>
          </div>

          <p className="text-xs text-emerald-200/80">
            Stage 4 compilation is automatically skipped. The target node requires zero Go compiler/SDK installation.
          </p>
        </div>
      )}
    </div>
  );
}
