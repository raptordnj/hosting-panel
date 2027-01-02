import { useEffect, useState, type FormEvent } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Palette, Save } from 'lucide-react';
import { useApiMutation } from '../../lib/queryClient';
import { ErrorBanner } from '../../components/ErrorBanner';
import {
  Button,
  Card,
  CardContent,
  CardHeader,
  SkeletonCard,
  useToast,
} from '../../components/ui';
import {
  hostingApi,
  hostingQueryKeys,
  type UpdateResellerBrandingRequest,
} from '../hosting/hostingApi';

export function ResellerBrandingPage() {
  const toast = useToast();

  const [companyName, setCompanyName] = useState('');
  const [logoURL, setLogoURL] = useState('');
  const [supportURL, setSupportURL] = useState('');
  const [nameserversRaw, setNameserversRaw] = useState('');
  const [suspendedHTML, setSuspendedHTML] = useState('');
  const [bandwidthHTML, setBandwidthHTML] = useState('');

  const brandingQuery = useQuery({
    queryKey: hostingQueryKeys.reseller.branding,
    queryFn: () => hostingApi.reseller.getBranding(),
  });

  useEffect(() => {
    if (!brandingQuery.data) return;
    setCompanyName(brandingQuery.data.company_name || brandingQuery.data.branding?.company_name || '');
    setLogoURL(brandingQuery.data.branding?.logo_url ?? '');
    setSupportURL(brandingQuery.data.branding?.support_url ?? '');
    setNameserversRaw((brandingQuery.data.nameservers ?? []).join('\n'));
    setSuspendedHTML(brandingQuery.data.branding?.suspended_html ?? '');
    setBandwidthHTML(brandingQuery.data.branding?.bandwidth_exceeded_html ?? '');
  }, [brandingQuery.data]);

  const saveMutation = useApiMutation({
    mutationFn: (req: UpdateResellerBrandingRequest) => hostingApi.reseller.updateBranding(req),
    invalidateKeys: [hostingQueryKeys.reseller.branding, hostingQueryKeys.reseller.overview],
    onSuccess: () => {
      toast.success('Branding Saved', 'White-label reseller branding updated.');
    },
  });

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (!brandingQuery.isSuccess) return;
    const nameservers = nameserversRaw
      .split(/[\n,]+/)
      .map((s) => s.trim())
      .filter(Boolean);

    const existingBranding = brandingQuery.data?.branding ?? {};
    saveMutation.mutate({
      company_name: companyName.trim(),
      nameservers,
      branding: {
        ...existingBranding,
        company_name: companyName.trim(),
        logo_url: logoURL.trim() || undefined,
        support_url: supportURL.trim() || undefined,
        suspended_html: suspendedHTML || undefined,
        bandwidth_exceeded_html: bandwidthHTML || undefined,
      },
    });
  };

  if (brandingQuery.isPending) {
    return <SkeletonCard rows={5} />;
  }

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-semibold tracking-tight text-[var(--hp-text-strong)]">
          White-Label Branding
        </h2>
        <p className="mt-1 text-sm text-[var(--hp-text-secondary)]">
          Customize your hosting brand, customer nameserver hints, and custom 503/509 suspension pages.
        </p>
      </div>

      <ErrorBanner error={brandingQuery.error ?? saveMutation.error} />

      <form onSubmit={handleSubmit} className="grid gap-6 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader
            title="Brand Identity &amp; Suspension Templates"
            icon={<Palette className="h-4 w-4 text-[var(--hp-accent)]" aria-hidden="true" />}
          />
          <CardContent className="space-y-4">
            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label htmlFor="brand-company" className="block text-xs font-medium text-[var(--hp-text)]">
                  Company Name
                </label>
                <input
                  id="brand-company"
                  type="text"
                  value={companyName}
                  onChange={(e) => setCompanyName(e.target.value)}
                  placeholder="Acme Cloud Hosting"
                  className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-2 text-sm"
                />
              </div>
              <div>
                <label htmlFor="brand-logo" className="block text-xs font-medium text-[var(--hp-text)]">
                  Logo URL
                </label>
                <input
                  id="brand-logo"
                  type="url"
                  value={logoURL}
                  onChange={(e) => setLogoURL(e.target.value)}
                  placeholder="https://cdn.acme.example/logo.svg"
                  className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-2 text-sm"
                />
              </div>
            </div>

            <div>
              <label htmlFor="brand-support" className="block text-xs font-medium text-[var(--hp-text)]">
                Support Portal URL
              </label>
              <input
                id="brand-support"
                type="url"
                value={supportURL}
                onChange={(e) => setSupportURL(e.target.value)}
                placeholder="https://support.acme.example"
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-2 text-sm"
              />
            </div>

            <div>
              <label htmlFor="brand-ns" className="block text-xs font-medium text-[var(--hp-text)]">
                Custom Nameservers (one per line)
              </label>
              <textarea
                id="brand-ns"
                rows={3}
                value={nameserversRaw}
                onChange={(e) => setNameserversRaw(e.target.value)}
                placeholder={'ns1.acme.example\nns2.acme.example'}
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-2 font-mono text-xs"
              />
            </div>

            <div>
              <label htmlFor="brand-503" className="block text-xs font-medium text-[var(--hp-text)]">
                Custom 503 Account Suspended Page (HTML/Text)
              </label>
              <textarea
                id="brand-503"
                rows={3}
                value={suspendedHTML}
                onChange={(e) => setSuspendedHTML(e.target.value)}
                placeholder="This hosting account has been suspended. Please contact billing support."
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-2 font-mono text-xs"
              />
            </div>

            <div>
              <label htmlFor="brand-509" className="block text-xs font-medium text-[var(--hp-text)]">
                Custom 509 Bandwidth Limit Exceeded Page (HTML/Text)
              </label>
              <textarea
                id="brand-509"
                rows={3}
                value={bandwidthHTML}
                onChange={(e) => setBandwidthHTML(e.target.value)}
                placeholder="Monthly bandwidth limit exceeded. Contact your provider to upgrade."
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-2 font-mono text-xs"
              />
            </div>

            <div className="flex justify-end">
              <Button
                type="submit"
                variant="primary"
                disabled={!brandingQuery.isSuccess}
                loading={saveMutation.isPending}
                leftIcon={<Save className="h-4 w-4" aria-hidden="true" />}
              >
                Save Branding
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader title="Customer Portal Preview" />
          <CardContent className="space-y-3 text-xs text-[var(--hp-text-secondary)]">
            <div className="rounded-lg border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-4">
              <div className="text-sm font-semibold text-[var(--hp-text-strong)]">
                {companyName || 'Your Hosting Brand'}
              </div>
              {supportURL && <div className="mt-1 truncate text-[var(--hp-accent)]">{supportURL}</div>}
              <div className="mt-3 space-y-1 font-mono text-[11px]">
                {nameserversRaw
                  .split(/[\n,]+/)
                  .map((s) => s.trim())
                  .filter(Boolean)
                  .map((ns) => (
                    <div key={ns}>{ns}</div>
                  ))}
              </div>
            </div>
          </CardContent>
        </Card>
      </form>
    </div>
  );
}
