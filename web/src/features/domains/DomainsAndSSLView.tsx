import { useMemo, useState, type FormEvent } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  ArrowRight,
  Globe,
  KeyRound,
  Lock,
  Plus,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  Trash2,
  Upload,
} from 'lucide-react';
import { useApiMutation } from '../../lib/queryClient';
import { ErrorBanner } from '../../components/ErrorBanner';
import { StatusBadge } from '../../components/StatusBadge';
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
  domainsApi,
  domainsQueryKeys,
  type Certificate,
  type CreateRedirectRequest,
  type RedirectStatusCode,
  type UploadCertificateRequest,
} from './domainsApi';

export interface DomainsAndSSLViewProps {
  appId: string;
  primaryDomain?: string;
  domains?: string[];
}

const MS_PER_DAY = 86_400_000;

interface ExpiryBadgeInfo {
  label: string;
  toneClass: string;
  state: 'healthy' | 'warning' | 'amber' | 'expired' | 'pending';
}

function getExpiryBadge(cert: Certificate): ExpiryBadgeInfo {
  if (cert.status === 'expired') {
    return {
      label: 'Expired',
      toneClass: 'border-rose-500/40 bg-rose-500/15 text-rose-300',
      state: 'expired',
    };
  }
  if (!cert.expires_at) {
    return {
      label: cert.status === 'issuing' || cert.status === 'pending' ? 'Issuing…' : 'No expiry',
      toneClass: 'border-slate-700 bg-slate-800/80 text-slate-300',
      state: 'pending',
    };
  }
  const expiresMs = Date.parse(cert.expires_at);
  if (Number.isNaN(expiresMs)) {
    return {
      label: 'Unknown expiry',
      toneClass: 'border-slate-700 bg-slate-800/80 text-slate-300',
      state: 'pending',
    };
  }
  const diffMs = expiresMs - Date.now();
  if (diffMs <= 0) {
    return {
      label: 'Expired',
      toneClass: 'border-rose-500/40 bg-rose-500/15 text-rose-300',
      state: 'expired',
    };
  }
  const days = Math.ceil(diffMs / MS_PER_DAY);
  if (days <= 14) {
    return {
      label: `${days}d left`,
      toneClass: 'border-amber-500/40 bg-amber-500/15 text-amber-300',
      state: 'amber',
    };
  }
  if (days > 30) {
    return {
      label: `${days}d left`,
      toneClass: 'border-emerald-500/35 bg-emerald-500/12 text-emerald-300',
      state: 'healthy',
    };
  }
  return {
    label: `${days}d left`,
    toneClass: 'border-sky-500/35 bg-sky-500/12 text-sky-300',
    state: 'warning',
  };
}

function getIssuerLabel(cert: Certificate): string {
  if (cert.is_custom) {
    return 'Custom';
  }
  const lower = cert.issuer.toLowerCase();
  if (!lower || lower.includes('letsencrypt') || lower.includes("let's encrypt")) {
    return "Let's Encrypt";
  }
  return cert.issuer;
}

const REDIRECT_STATUS_OPTIONS: Array<{ value: RedirectStatusCode; label: string }> = [
  { value: 301, label: '301 — Moved Permanently' },
  { value: 302, label: '302 — Found (Temporary)' },
  { value: 307, label: '307 — Temporary Redirect (Keep Method)' },
  { value: 308, label: '308 — Permanent Redirect (Keep Method)' },
];

export function DomainsAndSSLView({
  appId,
  primaryDomain,
  domains,
}: DomainsAndSSLViewProps) {
  const toast = useToast();

  const boundDomains = useMemo(() => {
    const seen = new Set<string>();
    const list: string[] = [];
    const push = (raw?: string) => {
      const normalized = raw?.trim().toLowerCase();
      if (!normalized || seen.has(normalized)) return;
      seen.add(normalized);
      list.push(normalized);
    };
    push(primaryDomain);
    for (const d of domains ?? []) {
      push(d);
    }
    return list;
  }, [primaryDomain, domains]);

  const [selectedAcmeDomain, setSelectedAcmeDomain] = useState<string>('');
  const effectiveAcmeDomain =
    selectedAcmeDomain && (boundDomains.length === 0 || boundDomains.includes(selectedAcmeDomain))
      ? selectedAcmeDomain
      : (boundDomains[0] ?? '');

  // Custom Cert Upload Drawer state
  const [uploadDrawerOpen, setUploadDrawerOpen] = useState(false);
  const [certDomain, setCertDomain] = useState('');
  const [certPem, setCertPem] = useState('');
  const [keyPem, setKeyPem] = useState('');
  const [chainPem, setChainPem] = useState('');
  const [certForceHttps, setCertForceHttps] = useState(true);
  const [certHsts, setCertHsts] = useState(false);
  const [certFormError, setCertFormError] = useState<string | null>(null);

  // Add Redirect Drawer state
  const [redirectDrawerOpen, setRedirectDrawerOpen] = useState(false);
  const [sourceHost, setSourceHost] = useState('');
  const [sourcePath, setSourcePath] = useState('/');
  const [targetUrl, setTargetUrl] = useState('');
  const [statusCode, setStatusCode] = useState<RedirectStatusCode>(301);
  const [preserveQuery, setPreserveQuery] = useState(true);
  const [redirectEnabled, setRedirectEnabled] = useState(true);
  const [redirectFormError, setRedirectFormError] = useState<string | null>(null);

  const [actionError, setActionError] = useState<unknown>(null);

  // Queries
  const certsQuery = useQuery({
    queryKey: domainsQueryKeys.certificates(appId),
    queryFn: () => domainsApi.listCertificates(appId),
  });

  const redirectsQuery = useQuery({
    queryKey: domainsQueryKeys.redirects(appId),
    queryFn: () => domainsApi.listRedirects(appId),
  });

  // Mutations (all immediately invalidate affected TanStack Query caches)
  const issueAcmeMutation = useApiMutation({
    mutationFn: (domainToIssue: string | undefined) => {
      const domain = domainToIssue?.trim() || undefined;
      const challengeType = domain?.startsWith('*.') ? 'dns-01' : 'http-01';
      return domainsApi.issueACMECertificate(appId, {
        ...(domain ? { domain } : {}),
        challenge_type: challengeType,
        auto_renew: true,
        force_https: true,
      });
    },
    invalidateKeys: [domainsQueryKeys.certificates(appId)],
    onSuccess: (cert) => {
      setActionError(null);
      toast.success(
        "Let's Encrypt ACME triggered",
        `${cert.domain} certificate status: ${cert.status}`,
      );
    },
    onError: (err) => {
      setActionError(err);
      toast.error('ACME issuance failed', err.detail || err.message);
    },
  });

  const uploadCertMutation = useApiMutation({
    mutationFn: (req: UploadCertificateRequest) =>
      domainsApi.uploadCustomCertificate(appId, req),
    invalidateKeys: [domainsQueryKeys.certificates(appId)],
    onSuccess: (cert) => {
      setCertFormError(null);
      setActionError(null);
      setUploadDrawerOpen(false);
      setCertDomain('');
      setCertPem('');
      setKeyPem('');
      setChainPem('');
      setCertForceHttps(true);
      setCertHsts(false);
      toast.success('Custom certificate installed', `${cert.domain} encrypted and saved.`);
    },
    onError: (err) => {
      setCertFormError(err.detail || err.message);
    },
  });

  const deleteCertMutation = useApiMutation({
    mutationFn: (certId: string) => domainsApi.deleteCertificate(appId, certId),
    invalidateKeys: [domainsQueryKeys.certificates(appId)],
    onSuccess: () => {
      setActionError(null);
      toast.success('Certificate deleted');
    },
    onError: (err) => {
      setActionError(err);
      toast.error('Failed to delete certificate', err.detail || err.message);
    },
  });

  const createRedirectMutation = useApiMutation({
    mutationFn: (req: CreateRedirectRequest) =>
      domainsApi.createRedirect(appId, req),
    invalidateKeys: [domainsQueryKeys.redirects(appId)],
    onSuccess: (red) => {
      setRedirectFormError(null);
      setActionError(null);
      setRedirectDrawerOpen(false);
      setSourceHost('');
      setSourcePath('/');
      setTargetUrl('');
      setStatusCode(301);
      setPreserveQuery(true);
      setRedirectEnabled(true);
      toast.success('Redirect rule added', `${red.source_path} → ${red.target_url} (${red.status_code})`);
    },
    onError: (err) => {
      setRedirectFormError(err.detail || err.message);
    },
  });

  const deleteRedirectMutation = useApiMutation({
    mutationFn: (redirectId: string) => domainsApi.deleteRedirect(appId, redirectId),
    invalidateKeys: [domainsQueryKeys.redirects(appId)],
    onSuccess: () => {
      setActionError(null);
      toast.success('Redirect rule removed');
    },
    onError: (err) => {
      setActionError(err);
      toast.error('Failed to remove redirect', err.detail || err.message);
    },
  });

  function openUploadDrawer() {
    setCertFormError(null);
    setCertDomain(effectiveAcmeDomain);
    setUploadDrawerOpen(true);
  }

  function openRedirectDrawer() {
    setRedirectFormError(null);
    setSourceHost('');
    setSourcePath('/');
    setTargetUrl('');
    setStatusCode(301);
    setPreserveQuery(true);
    setRedirectEnabled(true);
    setRedirectDrawerOpen(true);
  }

  function handleUploadSubmit(e: FormEvent) {
    e.preventDefault();
    setCertFormError(null);
    if (!certPem.trim()) {
      setCertFormError('Certificate PEM is required.');
      return;
    }
    if (!keyPem.trim()) {
      setCertFormError('Private Key PEM is required.');
      return;
    }
    uploadCertMutation.mutate({
      ...(certDomain.trim() ? { domain: certDomain.trim() } : {}),
      certificate_pem: certPem.trim(),
      private_key_pem: keyPem.trim(),
      ...(chainPem.trim() ? { chain_pem: chainPem.trim() } : {}),
      force_https: certForceHttps,
      hsts_enabled: certHsts,
    });
  }

  function handleRedirectSubmit(e: FormEvent) {
    e.preventDefault();
    setRedirectFormError(null);
    const trimmedTarget = targetUrl.trim();
    if (!trimmedTarget) {
      setRedirectFormError('Target URL is required.');
      return;
    }
    createRedirectMutation.mutate({
      ...(sourceHost.trim() ? { source_host: sourceHost.trim() } : {}),
      source_path: sourcePath.trim() || '/',
      target_url: trimmedTarget,
      status_code: statusCode,
      preserve_query: preserveQuery,
      enabled: redirectEnabled,
    });
  }

  const certificates = certsQuery.data ?? [];
  const redirects = redirectsQuery.data ?? [];

  return (
    <div className="space-y-6">
      {actionError ? (
        <ErrorBanner error={actionError} onDismiss={() => setActionError(null)} />
      ) : null}

      {/* Bound Domains Overview */}
      {boundDomains.length > 0 && (
        <Card className="p-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2 text-xs font-medium text-slate-300">
              <Globe className="h-4 w-4 text-sky-400" aria-hidden="true" />
              <span>Bound Domains</span>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {boundDomains.map((d) => (
                <span
                  key={d}
                  className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 font-mono text-xs ${
                    d === primaryDomain?.trim().toLowerCase()
                      ? 'border-sky-500/40 bg-sky-500/12 text-sky-200'
                      : 'border-slate-700/80 bg-slate-950/70 text-slate-300'
                  }`}
                >
                  {d}
                  {d === primaryDomain?.trim().toLowerCase() && (
                    <span className="text-[10px] font-sans uppercase tracking-wider text-sky-400">
                      primary
                    </span>
                  )}
                </span>
              ))}
            </div>
          </div>
        </Card>
      )}

      {/* SSL/TLS Certificates Section */}
      <Card>
        <CardHeader
          icon={<ShieldCheck className="h-4 w-4 text-emerald-400" aria-hidden="true" />}
          title="SSL / TLS Certificates"
          description="Automated Let's Encrypt ACME certificates and AES-256-GCM encrypted custom PEM certificates."
          badge={
            <span className="hp-num rounded-full border border-slate-700/80 bg-slate-950/70 px-2 py-0.5 font-mono text-[11px] text-slate-300">
              {certificates.length}
            </span>
          }
          actions={
            <div className="flex flex-wrap items-center gap-2">
              {boundDomains.length > 1 && (
                <select
                  aria-label="Target domain for ACME issuance"
                  value={effectiveAcmeDomain}
                  onChange={(e) => setSelectedAcmeDomain(e.target.value)}
                  className="h-8 rounded-lg border border-slate-700/80 bg-slate-950 px-2.5 font-mono text-xs text-slate-200 focus:border-sky-500 focus:outline-none"
                >
                  {boundDomains.map((d) => (
                    <option key={d} value={d}>
                      {d}
                    </option>
                  ))}
                </select>
              )}
              <Button
                variant="primary"
                size="sm"
                loading={issueAcmeMutation.isPending}
                onClick={() => issueAcmeMutation.mutate(effectiveAcmeDomain || undefined)}
                leftIcon={<Sparkles className="h-3.5 w-3.5" aria-hidden="true" />}
              >
                Issue Let's Encrypt ACME
              </Button>
              <Button
                variant="secondary"
                size="sm"
                onClick={openUploadDrawer}
                leftIcon={<Upload className="h-3.5 w-3.5" aria-hidden="true" />}
              >
                Upload Custom Cert/Key
              </Button>
            </div>
          }
        />

        <CardContent>
          {certsQuery.isError ? (
            <ErrorBanner error={certsQuery.error} title="Failed to load TLS certificates" />
          ) : certsQuery.isLoading ? (
            <SkeletonTable rows={3} />
          ) : certificates.length === 0 ? (
            <EmptyState
              icon={<Lock className="h-5 w-5" aria-hidden="true" />}
              title="No TLS certificates configured"
              description="Issue a free Let's Encrypt ACME certificate or upload a custom PEM certificate and private key."
              action={
                <div className="flex flex-wrap items-center justify-center gap-2">
                  <Button
                    variant="primary"
                    size="sm"
                    loading={issueAcmeMutation.isPending}
                    onClick={() => issueAcmeMutation.mutate(effectiveAcmeDomain || undefined)}
                    leftIcon={<Sparkles className="h-3.5 w-3.5" aria-hidden="true" />}
                  >
                    Issue Let's Encrypt ACME
                  </Button>
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={openUploadDrawer}
                    leftIcon={<Upload className="h-3.5 w-3.5" aria-hidden="true" />}
                  >
                    Upload Custom Cert/Key
                  </Button>
                </div>
              }
            />
          ) : (
            <div className="overflow-x-auto rounded-xl border border-slate-800/90 bg-slate-950/60">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
                    <th className="px-3.5 py-2.5">Domain</th>
                    <th className="px-3.5 py-2.5">Issuer</th>
                    <th className="px-3.5 py-2.5">Status &amp; Expiry</th>
                    <th className="px-3.5 py-2.5">Security Headers</th>
                    <th className="px-3.5 py-2.5 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {certificates.map((cert) => {
                    const expiry = getExpiryBadge(cert);
                    const issuerLabel = getIssuerLabel(cert);
                    const isDeleting =
                      deleteCertMutation.isPending && deleteCertMutation.variables === cert.id;

                    return (
                      <tr key={cert.id} className="hover:bg-slate-800/30">
                        <td className="px-3.5 py-3">
                          <div className="font-mono font-medium text-slate-100">{cert.domain}</div>
                          {cert.last_error && (
                            <div className="mt-1 text-[11px] text-rose-300">{cert.last_error}</div>
                          )}
                        </td>
                        <td className="px-3.5 py-3">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span
                              className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] font-medium ${
                                cert.is_custom
                                  ? 'border-violet-500/35 bg-violet-500/12 text-violet-300'
                                  : 'border-sky-500/35 bg-sky-500/12 text-sky-300'
                              }`}
                            >
                              {cert.is_custom ? (
                                <KeyRound className="h-3 w-3" aria-hidden="true" />
                              ) : (
                                <ShieldCheck className="h-3 w-3" aria-hidden="true" />
                              )}
                              {issuerLabel}
                            </span>
                            {cert.auto_renew && (
                              <span className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-900 px-1.5 py-0.5 text-[10px] text-slate-300">
                                <RefreshCw className="h-2.5 w-2.5 text-emerald-400" aria-hidden="true" />
                                Auto-Renew
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="px-3.5 py-3">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <StatusBadge status={cert.status} />
                            <span
                              data-expiry-state={expiry.state}
                              className={`hp-num inline-flex items-center rounded-full border px-2 py-0.5 font-mono text-[11px] font-medium ${expiry.toneClass}`}
                            >
                              {expiry.label}
                            </span>
                          </div>
                          {cert.expires_at && (
                            <div className="mt-1 font-mono text-[10px] text-slate-500">
                              Expires {new Date(cert.expires_at).toLocaleDateString()}
                            </div>
                          )}
                        </td>
                        <td className="px-3.5 py-3">
                          <div className="flex flex-wrap items-center gap-1.5">
                            {cert.force_https && (
                              <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-300">
                                <Lock className="h-2.5 w-2.5" aria-hidden="true" />
                                Force HTTPS
                              </span>
                            )}
                            {cert.hsts_enabled && (
                              <span className="inline-flex items-center rounded-full border border-sky-500/30 bg-sky-500/10 px-2 py-0.5 text-[11px] font-medium text-sky-300">
                                HSTS
                              </span>
                            )}
                            {!cert.force_https && !cert.hsts_enabled && (
                              <span className="text-slate-500">Standard TLS</span>
                            )}
                          </div>
                        </td>
                        <td className="px-3.5 py-3 text-right">
                          <Button
                            variant="danger"
                            size="xs"
                            loading={isDeleting}
                            aria-label={`Delete certificate for ${cert.domain}`}
                            onClick={() => deleteCertMutation.mutate(cert.id)}
                            leftIcon={<Trash2 className="h-3 w-3" aria-hidden="true" />}
                          >
                            Delete
                          </Button>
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

      {/* HTTP Redirects Section */}
      <Card>
        <CardHeader
          icon={<ArrowRight className="h-4 w-4 text-sky-400" aria-hidden="true" />}
          title="HTTP Redirects"
          description="Edge 301/302/307/308 redirect rules compiled directly into the application Nginx server block."
          badge={
            <span className="hp-num rounded-full border border-slate-700/80 bg-slate-950/70 px-2 py-0.5 font-mono text-[11px] text-slate-300">
              {redirects.length}
            </span>
          }
          actions={
            <Button
              variant="secondary"
              size="sm"
              onClick={openRedirectDrawer}
              leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
            >
              Add Redirect
            </Button>
          }
        />

        <CardContent>
          {redirectsQuery.isError ? (
            <ErrorBanner error={redirectsQuery.error} title="Failed to load HTTP redirects" />
          ) : redirectsQuery.isLoading ? (
            <SkeletonTable rows={3} />
          ) : redirects.length === 0 ? (
            <EmptyState
              icon={<ArrowRight className="h-5 w-5" aria-hidden="true" />}
              title="No HTTP redirect rules"
              description="Route legacy paths or alternate hostnames with 301, 302, 307, or 308 redirects."
              action={
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={openRedirectDrawer}
                  leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
                >
                  Add Redirect
                </Button>
              }
            />
          ) : (
            <div className="overflow-x-auto rounded-xl border border-slate-800/90 bg-slate-950/60">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
                    <th className="px-3.5 py-2.5">Source</th>
                    <th className="px-3.5 py-2.5">Target URL</th>
                    <th className="px-3.5 py-2.5">Status</th>
                    <th className="px-3.5 py-2.5">Options</th>
                    <th className="px-3.5 py-2.5 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {redirects.map((red) => {
                    const isDeleting =
                      deleteRedirectMutation.isPending &&
                      deleteRedirectMutation.variables === red.id;

                    return (
                      <tr key={red.id} className="hover:bg-slate-800/30">
                        <td className="px-3.5 py-3 font-mono text-slate-200">
                          <span className="text-slate-400">{red.source_host || '*'}</span>
                          <span>{red.source_path}</span>
                        </td>
                        <td className="px-3.5 py-3 font-mono text-sky-300">
                          {red.target_url}
                        </td>
                        <td className="px-3.5 py-3">
                          <span className="hp-num inline-flex items-center rounded-md border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[11px] font-semibold text-slate-200">
                            {red.status_code}
                          </span>
                        </td>
                        <td className="px-3.5 py-3">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <StatusBadge
                              status={red.enabled ? 'active' : 'disabled'}
                              label={red.enabled ? 'Enabled' : 'Disabled'}
                            />
                            <span
                              className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] ${
                                red.preserve_query
                                  ? 'border-sky-500/30 bg-sky-500/10 text-sky-300'
                                  : 'border-slate-700 bg-slate-900 text-slate-400'
                              }`}
                            >
                              {red.preserve_query ? 'Preserve Query' : 'Drop Query'}
                            </span>
                          </div>
                        </td>
                        <td className="px-3.5 py-3 text-right">
                          <Button
                            variant="danger"
                            size="xs"
                            loading={isDeleting}
                            aria-label={`Delete redirect ${red.source_path}`}
                            onClick={() => deleteRedirectMutation.mutate(red.id)}
                            leftIcon={<Trash2 className="h-3 w-3" aria-hidden="true" />}
                          >
                            Delete
                          </Button>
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

      {/* Upload Custom Certificate Slide-Over Drawer */}
      <Drawer
        open={uploadDrawerOpen}
        onClose={() => setUploadDrawerOpen(false)}
        title="Upload Custom SSL/TLS Certificate"
        description="Paste your X.509 PEM certificate and matching private key. Private keys are AES-256-GCM encrypted at rest and never exposed in API reads."
        widthClassName="max-w-xl"
        footer={
          <>
            <Button
              variant="ghost"
              size="sm"
              onClick={() => setUploadDrawerOpen(false)}
              disabled={uploadCertMutation.isPending}
            >
              Cancel
            </Button>
            <Button
              variant="primary"
              size="sm"
              type="submit"
              form="upload-custom-cert-form"
              loading={uploadCertMutation.isPending}
              leftIcon={<Upload className="h-3.5 w-3.5" aria-hidden="true" />}
            >
              Upload Certificate
            </Button>
          </>
        }
      >
        <form id="upload-custom-cert-form" onSubmit={handleUploadSubmit} className="space-y-4">
          {certFormError && (
            <ErrorBanner error={certFormError} title="Certificate Validation Error" />
          )}

          <div>
            <label
              htmlFor="custom-cert-domain"
              className="mb-1.5 block text-xs font-medium text-slate-300"
            >
              Domain (optional — derived from certificate SAN/CN if blank)
            </label>
            <input
              id="custom-cert-domain"
              type="text"
              value={certDomain}
              onChange={(e) => setCertDomain(e.target.value)}
              placeholder={primaryDomain || 'example.com'}
              className="w-full rounded-lg border border-slate-700/80 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
            />
          </div>

          <div>
            <label
              htmlFor="custom-cert-pem"
              className="mb-1.5 block text-xs font-medium text-slate-300"
            >
              Certificate PEM <span className="text-rose-400">*</span>
            </label>
            <textarea
              id="custom-cert-pem"
              rows={6}
              required
              value={certPem}
              onChange={(e) => setCertPem(e.target.value)}
              placeholder={'-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----'}
              className="w-full rounded-lg border border-slate-700/80 bg-slate-950 p-3 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
            />
          </div>

          <div>
            <label
              htmlFor="custom-key-pem"
              className="mb-1.5 block text-xs font-medium text-slate-300"
            >
              Private Key PEM <span className="text-rose-400">*</span>
            </label>
            <textarea
              id="custom-key-pem"
              rows={6}
              required
              value={keyPem}
              onChange={(e) => setKeyPem(e.target.value)}
              placeholder={'-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----'}
              className="w-full rounded-lg border border-slate-700/80 bg-slate-950 p-3 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
            />
          </div>

          <div>
            <label
              htmlFor="custom-chain-pem"
              className="mb-1.5 block text-xs font-medium text-slate-300"
            >
              Intermediate Chain PEM (optional)
            </label>
            <textarea
              id="custom-chain-pem"
              rows={4}
              value={chainPem}
              onChange={(e) => setChainPem(e.target.value)}
              placeholder={'-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----'}
              className="w-full rounded-lg border border-slate-700/80 bg-slate-950 p-3 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
            />
          </div>

          <div className="grid gap-3 rounded-xl border border-slate-800 bg-slate-950/60 p-3.5 sm:grid-cols-2">
            <label className="flex cursor-pointer items-center gap-2.5 text-xs text-slate-200">
              <input
                type="checkbox"
                checked={certForceHttps}
                onChange={(e) => setCertForceHttps(e.target.checked)}
                className="h-4 w-4 rounded border-slate-600 bg-slate-900 text-sky-500 focus:ring-sky-500/40"
              />
              <span>Force HTTPS Redirect</span>
            </label>
            <label className="flex cursor-pointer items-center gap-2.5 text-xs text-slate-200">
              <input
                type="checkbox"
                checked={certHsts}
                onChange={(e) => setCertHsts(e.target.checked)}
                className="h-4 w-4 rounded border-slate-600 bg-slate-900 text-sky-500 focus:ring-sky-500/40"
              />
              <span>Enable HSTS Header</span>
            </label>
          </div>
        </form>
      </Drawer>

      {/* Add Redirect Slide-Over Drawer */}
      <Drawer
        open={redirectDrawerOpen}
        onClose={() => setRedirectDrawerOpen(false)}
        title="Add HTTP Redirect"
        description="Configure an edge redirect rule (301, 302, 307, or 308) for this application."
        footer={
          <>
            <Button
              variant="ghost"
              size="sm"
              onClick={() => setRedirectDrawerOpen(false)}
              disabled={createRedirectMutation.isPending}
            >
              Cancel
            </Button>
            <Button
              variant="primary"
              size="sm"
              type="submit"
              form="add-redirect-form"
              loading={createRedirectMutation.isPending}
              leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
            >
              Save Redirect
            </Button>
          </>
        }
      >
        <form id="add-redirect-form" onSubmit={handleRedirectSubmit} className="space-y-4">
          {redirectFormError && (
            <ErrorBanner error={redirectFormError} title="Redirect Validation Error" />
          )}

          <div>
            <label
              htmlFor="redirect-source-host"
              className="mb-1.5 block text-xs font-medium text-slate-300"
            >
              Source Host (optional — leave blank to match all app domains)
            </label>
            <input
              id="redirect-source-host"
              type="text"
              value={sourceHost}
              onChange={(e) => setSourceHost(e.target.value)}
              placeholder="www.example.com"
              className="w-full rounded-lg border border-slate-700/80 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
            />
          </div>

          <div>
            <label
              htmlFor="redirect-source-path"
              className="mb-1.5 block text-xs font-medium text-slate-300"
            >
              Source Path
            </label>
            <input
              id="redirect-source-path"
              type="text"
              value={sourcePath}
              onChange={(e) => setSourcePath(e.target.value)}
              placeholder="/legacy"
              className="w-full rounded-lg border border-slate-700/80 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
            />
          </div>

          <div>
            <label
              htmlFor="redirect-target-url"
              className="mb-1.5 block text-xs font-medium text-slate-300"
            >
              Target URL <span className="text-rose-400">*</span>
            </label>
            <input
              id="redirect-target-url"
              type="text"
              required
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
              placeholder="https://example.com/new-path"
              className="w-full rounded-lg border border-slate-700/80 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
            />
          </div>

          <div>
            <label
              htmlFor="redirect-status-code"
              className="mb-1.5 block text-xs font-medium text-slate-300"
            >
              HTTP Status Code
            </label>
            <select
              id="redirect-status-code"
              value={statusCode}
              onChange={(e) => setStatusCode(Number(e.target.value) as RedirectStatusCode)}
              className="w-full rounded-lg border border-slate-700/80 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
            >
              {REDIRECT_STATUS_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>

          <div className="grid gap-3 rounded-xl border border-slate-800 bg-slate-950/60 p-3.5 sm:grid-cols-2">
            <label className="flex cursor-pointer items-center gap-2.5 text-xs text-slate-200">
              <input
                type="checkbox"
                checked={preserveQuery}
                onChange={(e) => setPreserveQuery(e.target.checked)}
                className="h-4 w-4 rounded border-slate-600 bg-slate-900 text-sky-500 focus:ring-sky-500/40"
              />
              <span>Preserve Query String</span>
            </label>
            <label className="flex cursor-pointer items-center gap-2.5 text-xs text-slate-200">
              <input
                type="checkbox"
                checked={redirectEnabled}
                onChange={(e) => setRedirectEnabled(e.target.checked)}
                className="h-4 w-4 rounded border-slate-600 bg-slate-900 text-sky-500 focus:ring-sky-500/40"
              />
              <span>Rule Enabled</span>
            </label>
          </div>
        </form>
      </Drawer>
    </div>
  );
}
