import { useState, type FormEvent } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  KeyRound,
  Plus,
  RefreshCw,
  Shield,
  ShieldBan,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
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
import { useApiMutation } from '../../lib/queryClient';
import {
  securityApi,
  securityQueryKeys,
  type CreateSiteRuleRequest,
  type SiteRule,
  type SiteRuleKind,
} from './securityApi';

const KIND_META: Record<
  SiteRuleKind,
  { label: string; badgeClass: string; Icon: typeof KeyRound }
> = {
  basic_auth: {
    label: 'HTTP Basic Auth',
    badgeClass: 'border-sky-500/35 bg-sky-500/12 text-sky-300',
    Icon: KeyRound,
  },
  ip_allow: {
    label: 'IP Allow',
    badgeClass: 'border-emerald-500/35 bg-emerald-500/12 text-emerald-300',
    Icon: ShieldCheck,
  },
  ip_deny: {
    label: 'IP Deny',
    badgeClass: 'border-rose-500/35 bg-rose-500/12 text-rose-300',
    Icon: ShieldBan,
  },
};

export function SiteSecurityView({ appId }: { appId: string }) {
  const toast = useToast();

  const [drawerOpen, setDrawerOpen] = useState(false);
  const [kind, setKind] = useState<SiteRuleKind>('basic_auth');
  const [pathPrefix, setPathPrefix] = useState('/');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [cidr, setCidr] = useState('');
  const [label, setLabel] = useState('');
  const [actionError, setActionError] = useState<unknown>(null);

  const rulesQuery = useQuery({
    queryKey: securityQueryKeys.siteRules(appId),
    queryFn: () => securityApi.listSiteRules(appId),
    enabled: Boolean(appId),
  });

  const resetForm = () => {
    setKind('basic_auth');
    setPathPrefix('/');
    setUsername('');
    setPassword('');
    setCidr('');
    setLabel('');
  };

  const createMutation = useApiMutation({
    mutationFn: (req: CreateSiteRuleRequest) => securityApi.createSiteRule(appId, req),
    invalidateKeys: [securityQueryKeys.siteRules(appId)],
    onSuccess: (created) => {
      setActionError(null);
      setDrawerOpen(false);
      resetForm();
      toast.success('Security rule added', `${KIND_META[created.kind].label} on ${created.path_prefix}`);
    },
    onError: (err) => setActionError(err),
  });

  const deleteMutation = useApiMutation({
    mutationFn: (rule: SiteRule) => securityApi.deleteSiteRule(appId, rule.id),
    invalidateKeys: [securityQueryKeys.siteRules(appId)],
    onSuccess: () => {
      setActionError(null);
      toast.success('Security rule deleted');
    },
    onError: (err) => setActionError(err),
  });

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    setActionError(null);
    const trimmedPath = pathPrefix.trim() || '/';
    const trimmedLabel = label.trim();

    if (kind === 'basic_auth') {
      if (!username.trim() || !password) return;
      createMutation.mutate({
        kind: 'basic_auth',
        path_prefix: trimmedPath,
        username: username.trim(),
        password,
        ...(trimmedLabel ? { label: trimmedLabel } : {}),
      });
      return;
    }

    if (!cidr.trim()) return;
    createMutation.mutate({
      kind,
      path_prefix: trimmedPath,
      cidr: cidr.trim(),
      ...(trimmedLabel ? { label: trimmedLabel } : {}),
    });
  };

  const rules = rulesQuery.data?.rules ?? [];
  const canSubmit =
    kind === 'basic_auth'
      ? Boolean(username.trim() && password)
      : Boolean(cidr.trim());

  return (
    <Card>
      <CardHeader
        title="Site Access Security"
        description="Protect application routes with HTTP Basic Auth credentials and IP Allow/Deny CIDR access controls."
        icon={<Shield className="h-4 w-4 text-sky-400" aria-hidden="true" />}
        badge={
          <span className="rounded-full border border-slate-700 bg-slate-800/80 px-2 py-0.5 font-mono text-[11px] text-slate-300">
            {rules.length}
          </span>
        }
        actions={
          <>
            <Button
              variant="secondary"
              size="sm"
              leftIcon={<RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={() => void rulesQuery.refetch()}
              loading={rulesQuery.isFetching && !rulesQuery.isLoading}
            >
              Refresh
            </Button>
            <Button
              variant="primary"
              size="sm"
              leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={() => {
                setActionError(null);
                setDrawerOpen(true);
              }}
            >
              Add Security Rule
            </Button>
          </>
        }
      />

      <CardContent className="space-y-4">
        {rulesQuery.error && (
          <ErrorBanner error={rulesQuery.error} title="Failed to load site security rules" />
        )}
        {actionError ? (
          <ErrorBanner error={actionError} onDismiss={() => setActionError(null)} />
        ) : null}

        {rulesQuery.isLoading ? (
          <SkeletonTable rows={3} columns={5} />
        ) : rules.length === 0 ? (
          <EmptyState
            icon={<Shield className="h-5 w-5" aria-hidden="true" />}
            title="No site security rules configured"
            description="Add HTTP Basic Authentication for staging/admin paths or restrict traffic with IP Allow / IP Deny CIDR rules."
            action={
              <Button
                variant="primary"
                size="sm"
                leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
                onClick={() => setDrawerOpen(true)}
              >
                Add Security Rule
              </Button>
            }
          />
        ) : (
          <div className="overflow-x-auto rounded-lg border border-slate-800/90">
            <table className="w-full border-collapse text-left text-xs">
              <thead className="border-b border-slate-800 bg-slate-950/60 text-[11px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-3.5 py-2.5 font-medium">Type</th>
                  <th className="px-3.5 py-2.5 font-medium">Path Prefix</th>
                  <th className="px-3.5 py-2.5 font-medium">Rule Target</th>
                  <th className="px-3.5 py-2.5 font-medium">Label</th>
                  <th className="px-3.5 py-2.5 text-right font-medium">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {rules.map((rule) => {
                  const meta = KIND_META[rule.kind] ?? KIND_META.ip_deny;
                  const Icon = meta.Icon;
                  const deleting =
                    deleteMutation.isPending && deleteMutation.variables?.id === rule.id;
                  return (
                    <tr key={rule.id} className="hover:bg-slate-800/35">
                      <td className="px-3.5 py-3 align-middle">
                        <span
                          className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] font-medium ${meta.badgeClass}`}
                        >
                          <Icon className="h-3 w-3" aria-hidden="true" />
                          {meta.label}
                        </span>
                      </td>
                      <td className="px-3.5 py-3 align-middle font-mono text-slate-200">
                        {rule.path_prefix || '/'}
                      </td>
                      <td className="px-3.5 py-3 align-middle font-mono text-slate-300">
                        {rule.kind === 'basic_auth' ? (
                          <span>
                            {rule.username ? `${rule.username}:********` : rule.masked_value}
                          </span>
                        ) : (
                          <span>{rule.cidr || rule.masked_value}</span>
                        )}
                      </td>
                      <td className="px-3.5 py-3 align-middle text-slate-400">
                        {rule.label || '—'}
                      </td>
                      <td className="px-3.5 py-3 text-right align-middle">
                        <Button
                          variant="danger"
                          size="xs"
                          loading={deleting}
                          leftIcon={<Trash2 className="h-3 w-3" aria-hidden="true" />}
                          onClick={() => {
                            setActionError(null);
                            deleteMutation.mutate(rule);
                          }}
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

      <Drawer
        open={drawerOpen}
        onClose={() => setDrawerOpen(false)}
        title="Add Site Security Rule"
        description="Configure HTTP Basic Auth or IP Allow/Deny CIDR rules for this application."
        footer={
          <>
            <Button variant="ghost" size="sm" onClick={() => setDrawerOpen(false)}>
              Cancel
            </Button>
            <Button
              type="submit"
              form="add-site-rule-form"
              variant="primary"
              size="sm"
              loading={createMutation.isPending}
              disabled={!canSubmit}
            >
              Add Rule
            </Button>
          </>
        }
      >
        <form id="add-site-rule-form" onSubmit={handleSubmit} className="space-y-4">
          <div className="space-y-1.5">
            <label htmlFor="site-rule-kind" className="block text-xs font-medium text-slate-300">
              Rule Type
            </label>
            <select
              id="site-rule-kind"
              value={kind}
              onChange={(e) => setKind(e.target.value as SiteRuleKind)}
              className="w-full rounded-lg border border-slate-700/80 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
            >
              <option value="basic_auth">HTTP Basic Auth</option>
              <option value="ip_allow">IP Allow (CIDR)</option>
              <option value="ip_deny">IP Deny (CIDR)</option>
            </select>
          </div>

          <div className="space-y-1.5">
            <label htmlFor="site-rule-path" className="block text-xs font-medium text-slate-300">
              Path Prefix
            </label>
            <input
              id="site-rule-path"
              type="text"
              required
              placeholder="/admin"
              value={pathPrefix}
              onChange={(e) => setPathPrefix(e.target.value)}
              className="w-full rounded-lg border border-slate-700/80 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
            />
          </div>

          {kind === 'basic_auth' ? (
            <>
              <div className="space-y-1.5">
                <label
                  htmlFor="site-rule-username"
                  className="block text-xs font-medium text-slate-300"
                >
                  Username
                </label>
                <input
                  id="site-rule-username"
                  type="text"
                  required
                  autoComplete="off"
                  placeholder="e.g. staging_user"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  className="w-full rounded-lg border border-slate-700/80 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
                />
              </div>

              <div className="space-y-1.5">
                <label
                  htmlFor="site-rule-password"
                  className="block text-xs font-medium text-slate-300"
                >
                  Password
                </label>
                <input
                  id="site-rule-password"
                  type="password"
                  required
                  autoComplete="new-password"
                  placeholder="Strong password (stored as bcrypt hash)"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="w-full rounded-lg border border-slate-700/80 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
                />
              </div>
            </>
          ) : (
            <div className="space-y-1.5">
              <label htmlFor="site-rule-cidr" className="block text-xs font-medium text-slate-300">
                IP Address or CIDR
              </label>
              <input
                id="site-rule-cidr"
                type="text"
                required
                placeholder="e.g. 203.0.113.0/24 or 198.51.100.10"
                value={cidr}
                onChange={(e) => setCidr(e.target.value)}
                className="w-full rounded-lg border border-slate-700/80 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
              />
            </div>
          )}

          <div className="space-y-1.5">
            <label htmlFor="site-rule-label" className="block text-xs font-medium text-slate-300">
              Label <span className="font-normal text-slate-500">(optional)</span>
            </label>
            <input
              id="site-rule-label"
              type="text"
              placeholder="e.g. Office VPN or Staging gate"
              value={label}
              onChange={(e) => setLabel(e.target.value)}
              className="w-full rounded-lg border border-slate-700/80 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
            />
          </div>
        </form>
      </Drawer>
    </Card>
  );
}
