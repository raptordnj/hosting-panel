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

const INPUT_CLASS =
  'w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-2 text-xs text-[var(--hp-text-strong)] placeholder:text-[var(--hp-text-muted)] focus:border-[var(--hp-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--hp-ring)]';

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
      toneClass: 'border-rose-500/30 bg-rose-500/10 text-rose-500',
      state: 'expired',
    };
  }
  if (!cert.expires_at) {
    return {
      label: cert.status === 'issuing' || cert.status === 'pending' ? 'Issuing…' : 'No expiry',
      toneClass: 'border-[var(--hp-border-strong)] bg-[var(--hp-subtle)] text-[var(--hp-text-secondary)]',
      state: 'pending',
    };
  }
  const expiresMs = Date.parse(cert.expires_at);
  if (Number.isNaN(expiresMs)) {
    return {
      label: 'Unknown expiry',
      toneClass: 'border-[var(--hp-border-strong)] bg-[var(--hp-subtle)] text-[var(--hp-text-secondary)]',
      state: 'pending',
    };
  }
  const diffMs = expiresMs - Date.now();
  if (diffMs <= 0) {
    return {
      label: 'Expired',
      toneClass: 'border-rose-500/30 bg-rose-500/10 text-rose-500',
      state: 'expired',
    };
  }
  const days = Math.ceil(diffMs / MS_PER_DAY);
  if (days <= 14) {
    return {
      label: `${days}d left`,
      toneClass: 'border-amber-500/30 bg-amber-500/10 text-amber-500',
      state: 'amber',
    };
  }
  if (days > 30) {
    return {
      label: `${days}d left`,
      toneClass: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-500',
      state: 'healthy',
    };
  }
  return {
    label: `${days}d left`,
    toneClass: 'border-sky-500/30 bg-sky-500/10 text-sky-500',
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

  // Mutations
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
    mutationFn: (req: CreateRedirectRequest) => domainsApi.createRedirect(appId, req),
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
      toast.success(
        'Redirect rule added',
        `${red.source_path} → ${red.target_url} (${red.status_code})`,
      );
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
        <Card className="p-4 sm:p-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2 text-xs font-medium text-[var(--hp-text-secondary)]">
              <Globe className="h-4 w-4" aria-hidden="true" />
              <span>Bound Domains</span>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {boundDomains.map((d) => {
                const isPrimary = d === primaryDomain?.trim().toLowerCase();
                return (
                  <span
                    key={d}
                    className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 font-mono text-xs ${
                      isPrimary
                        ? 'border-[var(--hp-accent-border)] bg-[var(--hp-accent-soft)] text-[var(--hp-accent-text)]'
                        : 'border-[var(--hp-border-strong)] bg-[var(--hp-subtle)] text-[var(--hp-text)]'
                    }`}
                  >
                    {d}
                    {isPrimary && (
                      <span className="font-sans text-[11px] font-medium opacity-80">primary</span>
                    )}
                  </span>
                );
              })}
            </div>
          </div>
        </Card>
      )}

      {/* SSL/TLS Certificates Section */}
      <Card>
        <CardHeader
          icon={<ShieldCheck className="h-4 w-4 text-[var(--hp-text-secondary)]" aria-hidden="true" />}
          title="SSL / TLS Certificates"
          description="Automated Let's Encrypt ACME certificates and encrypted custom PEM certificates."
          badge={
            <span className="hp-num rounded-full border border-[var(--hp-border)] bg-[var(--hp-subtle)] px-2 py-0.5 text-xs font-medium text-[var(--hp-text-secondary)]">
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
                  className="h-8 rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-2.5 font-mono text-xs text-[var(--hp-text-strong)] focus:border-[var(--hp-accent)] focus:outline-none"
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
                Issue Let&apos;s Encrypt ACME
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
                    Issue Let&apos;s Encrypt ACME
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
            <div className="overflow-x-auto rounded-xl border border-[var(--hp-border)]">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-[var(--hp-border)] bg-[var(--hp-elevated)] font-medium text-[var(--hp-text-secondary)]">
                    <th className="px-4 py-3">Domain</th>
                    <th className="px-4 py-3">Issuer</th>
                    <th className="px-4 py-3">Status &amp; Expiry</th>
                    <th className="px-4 py-3">Security Headers</th>
                    <th className="px-4 py-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--hp-border)]">
                  {certificates.map((cert) => {
                    const expiry = getExpiryBadge(cert);
                    const issuerLabel = getIssuerLabel(cert);
                    const isDeleting =
                      deleteCertMutation.isPending && deleteCertMutation.variables === cert.id;

                    return (
                      <tr
                        key={cert.id}
                        className="transition-colors hover:bg-[var(--hp-elevated)]/70"
                      >
                        <td className="px-4 py-3.5">
                          <div className="font-mono font-medium text-[var(--hp-text-strong)]">
                            {cert.domain}
                          </div>
                          {cert.last_error && (
                            <div className="mt-1 text-[11px] text-rose-500">{cert.last_error}</div>
                          )}
                        </td>
                        <td className="px-4 py-3.5">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="inline-flex items-center gap-1 rounded-full border border-[var(--hp-border-strong)] bg-[var(--hp-subtle)] px-2.5 py-0.5 text-[11px] font-medium text-[var(--hp-text)]">
                              {cert.is_custom ? (
                                <KeyRound className="h-3 w-3 text-[var(--hp-text-secondary)]" aria-hidden="true" />
                              ) : (
                                <ShieldCheck className="h-3 w-3 text-[var(--hp-text-secondary)]" aria-hidden="true" />
                              )}
                              {issuerLabel}
                            </span>
                            {cert.auto_renew && (
                              <span className="inline-flex items-center gap-1 rounded-full border border-[var(--hp-border)] bg-[var(--hp-elevated)] px-2 py-0.5 text-[11px] text-[var(--hp-text-secondary)]">
                                <RefreshCw className="h-2.5 w-2.5 text-emerald-500" aria-hidden="true" />
                                Auto-Renew
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="px-4 py-3.5">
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
                            <div className="mt-1 text-[11px] text-[var(--hp-text-muted)]">
                              Expires {new Date(cert.expires_at).toLocaleDateString()}
                            </div>
                          )}
                        </td>
                        <td className="px-4 py-3.5">
                          <div className="flex flex-wrap items-center gap-1.5">
                            {cert.force_https && (
                              <span className="inline-flex items-center gap-1 rounded-full border border-[var(--hp-border-strong)] bg-[var(--hp-subtle)] px-2 py-0.5 text-[11px] font-medium text-[var(--hp-text)]">
                                <Lock className="h-2.5 w-2.5 text-emerald-500" aria-hidden="true" />
                                Force HTTPS
                              </span>
                            )}
                            {cert.hsts_enabled && (
                              <span className="inline-flex items-center rounded-full border border-[var(--hp-border-strong)] bg-[var(--hp-subtle)] px-2 py-0.5 text-[11px] font-medium text-[var(--hp-text)]">
                                HSTS
                              </span>
                            )}
                            {!cert.force_https && !cert.hsts_enabled && (
                              <span className="text-[var(--hp-text-muted)]">Standard TLS</span>
                            )}
                          </div>
                        </td>
                        <td className="px-4 py-3.5 text-right">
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
          icon={<ArrowRight className="h-4 w-4 text-[var(--hp-text-secondary)]" aria-hidden="true" />}
          title="HTTP Redirects"
          description="Edge 301/302/307/308 redirect rules compiled directly into the site's Nginx configuration."
          badge={
            <span className="hp-num rounded-full border border-[var(--hp-border)] bg-[var(--hp-subtle)] px-2 py-0.5 text-xs font-medium text-[var(--hp-text-secondary)]">
              {redirects.length}
            </span>
          }
          actions={
            <Button
              variant="primary"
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
                  variant="primary"
                  size="sm"
                  onClick={openRedirectDrawer}
                  leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
                >
                  Add Redirect
                </Button>
              }
            />
          ) : (
            <div className="overflow-x-auto rounded-xl border border-[var(--hp-border)]">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-[var(--hp-border)] bg-[var(--hp-elevated)] font-medium text-[var(--hp-text-secondary)]">
                    <th className="px-4 py-3">Source</th>
                    <th className="px-4 py-3">Target URL</th>
                    <th className="px-4 py-3">Status</th>
                    <th className="px-4 py-3">Options</th>
                    <th className="px-4 py-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--hp-border)]">
                  {redirects.map((red) => {
                    const isDeleting =
                      deleteRedirectMutation.isPending &&
                      deleteRedirectMutation.variables === red.id;

                    return (
                      <tr
                        key={red.id}
                        className="transition-colors hover:bg-[var(--hp-elevated)]/70"
                      >
                        <td className="px-4 py-3.5 font-mono text-[var(--hp-text-strong)]">
                          <span className="text-[var(--hp-text-secondary)]">
                            {red.source_host || '*'}
                          </span>
                          <span>{red.source_path}</span>
                        </td>
                        <td className="px-4 py-3.5 font-mono text-[var(--hp-accent-text)]">
                          {red.target_url}
                        </td>
                        <td className="px-4 py-3.5">
                          <span className="hp-num inline-flex items-center rounded-md border border-[var(--hp-border-strong)] bg-[var(--hp-subtle)] px-2 py-0.5 font-mono text-[11px] font-semibold text-[var(--hp-text-strong)]">
                            {red.status_code}
                          </span>
                        </td>
                        <td className="px-4 py-3.5">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <StatusBadge
                              status={red.enabled ? 'active' : 'disabled'}
                              label={red.enabled ? 'Enabled' : 'Disabled'}
                            />
                            <span className="inline-flex items-center rounded-full border border-[var(--hp-border)] bg-[var(--hp-elevated)] px-2 py-0.5 text-[11px] text-[var(--hp-text-secondary)]">
                              {red.preserve_query ? 'Preserve Query' : 'Drop Query'}
                            </span>
                          </div>
                        </td>
                        <td className="px-4 py-3.5 text-right">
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
        description="Paste your X.509 PEM certificate and matching private key. Keys are encrypted at rest."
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
              className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
            >
              Domain (optional — derived from certificate SAN/CN if blank)
            </label>
            <input
              id="custom-cert-domain"
              type="text"
              value={certDomain}
              onChange={(e) => setCertDomain(e.target.value)}
              placeholder={primaryDomain || 'example.com'}
              className={`${INPUT_CLASS} font-mono`}
            />
          </div>

          <div>
            <label
              htmlFor="custom-cert-pem"
              className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
            >
              Certificate PEM <span className="text-rose-500">*</span>
            </label>
            <textarea
              id="custom-cert-pem"
              rows={6}
              required
              value={certPem}
              onChange={(e) => setCertPem(e.target.value)}
              placeholder={'-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----'}
              className={`${INPUT_CLASS} p-3 font-mono`}
            />
          </div>

          <div>
            <label
              htmlFor="custom-key-pem"
              className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
            >
              Private Key PEM <span className="text-rose-500">*</span>
            </label>
            <textarea
              id="custom-key-pem"
              rows={6}
              required
              value={keyPem}
              onChange={(e) => setKeyPem(e.target.value)}
              placeholder={'-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----'}
              className={`${INPUT_CLASS} p-3 font-mono`}
            />
          </div>

          <div>
            <label
              htmlFor="custom-chain-pem"
              className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
            >
              Intermediate Chain PEM (optional)
            </label>
            <textarea
              id="custom-chain-pem"
              rows={4}
              value={chainPem}
              onChange={(e) => setChainPem(e.target.value)}
              placeholder={'-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----'}
              className={`${INPUT_CLASS} p-3 font-mono`}
            />
          </div>

          <div className="grid gap-3 rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-3.5 sm:grid-cols-2">
            <label className="flex cursor-pointer items-center gap-2.5 text-xs text-[var(--hp-text)]">
              <input
                type="checkbox"
                checked={certForceHttps}
                onChange={(e) => setCertForceHttps(e.target.checked)}
                className="h-4 w-4 rounded border-[var(--hp-border-strong)] accent-[var(--hp-accent)]"
              />
              <span>Force HTTPS Redirect</span>
            </label>
            <label className="flex cursor-pointer items-center gap-2.5 text-xs text-[var(--hp-text)]">
              <input
                type="checkbox"
                checked={certHsts}
                onChange={(e) => setCertHsts(e.target.checked)}
                className="h-4 w-4 rounded border-[var(--hp-border-strong)] accent-[var(--hp-accent)]"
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
        description="Configure an edge redirect rule (301, 302, 307, or 308) for this site."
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
              className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
            >
              Source Host (optional — leave blank to match all app domains)
            </label>
            <input
              id="redirect-source-host"
              type="text"
              value={sourceHost}
              onChange={(e) => setSourceHost(e.target.value)}
              placeholder="www.example.com"
              className={`${INPUT_CLASS} font-mono`}
            />
          </div>

          <div>
            <label
              htmlFor="redirect-source-path"
              className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
            >
              Source Path
            </label>
            <input
              id="redirect-source-path"
              type="text"
              value={sourcePath}
              onChange={(e) => setSourcePath(e.target.value)}
              placeholder="/legacy"
              className={`${INPUT_CLASS} font-mono`}
            />
          </div>

          <div>
            <label
              htmlFor="redirect-target-url"
              className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
            >
              Target URL <span className="text-rose-500">*</span>
            </label>
            <input
              id="redirect-target-url"
              type="text"
              required
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
              placeholder="https://example.com/new-path"
              className={`${INPUT_CLASS} font-mono`}
            />
          </div>

          <div>
            <label
              htmlFor="redirect-status-code"
              className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
            >
              HTTP Status Code
            </label>
            <select
              id="redirect-status-code"
              value={statusCode}
              onChange={(e) => setStatusCode(Number(e.target.value) as RedirectStatusCode)}
              className={INPUT_CLASS}
            >
              {REDIRECT_STATUS_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>

          <div className="grid gap-3 rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-3.5 sm:grid-cols-2">
            <label className="flex cursor-pointer items-center gap-2.5 text-xs text-[var(--hp-text)]">
              <input
                type="checkbox"
                checked={preserveQuery}
                onChange={(e) => setPreserveQuery(e.target.checked)}
                className="h-4 w-4 rounded border-[var(--hp-border-strong)] accent-[var(--hp-accent)]"
              />
              <span>Preserve Query String</span>
            </label>
            <label className="flex cursor-pointer items-center gap-2.5 text-xs text-[var(--hp-text)]">
              <input
                type="checkbox"
                checked={redirectEnabled}
                onChange={(e) => setRedirectEnabled(e.target.checked)}
                className="h-4 w-4 rounded border-[var(--hp-border-strong)] accent-[var(--hp-accent)]"
              />
              <span>Rule Enabled</span>
            </label>
          </div>
        </form>
      </Drawer>
    </div>
  );
}
