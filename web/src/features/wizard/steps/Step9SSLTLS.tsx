import { useState } from 'react';
import {
  FolderCode,
  Globe,
  Info,
  Lock,
  Network,
  Plus,
  Trash2,
} from 'lucide-react';
import { StatusBadge } from '../../../components/StatusBadge';
import type {
  AcmeChallengeType,
  DnsProviderType,
  LoadBalanceStrategy,
  WizardDraft,
  WizardVisibility,
} from '../wizardTypes';

interface Step9SSLTLSProps {
  draft: WizardDraft;
  visibility: WizardVisibility;
  onChange: (patch: Partial<WizardDraft>) => void;
}

export function Step9SSLTLS({ draft, visibility, onChange }: Step9SSLTLSProps) {
  const [newUpstreamAddr, setNewUpstreamAddr] = useState('');
  const [newUpstreamWeight, setNewUpstreamWeight] = useState('1');

  const [newStaticPrefix, setNewStaticPrefix] = useState('');
  const [newStaticPath, setNewStaticPath] = useState('');

  if (draft.workerOnly) {
    return (
      <div className="flex items-start gap-3 rounded-xl border border-sky-500/30 bg-sky-950/20 p-5">
        <Info className="mt-0.5 h-5 w-5 shrink-0 text-sky-400" aria-hidden="true" />
        <div className="space-y-1">
          <h3 className="font-semibold text-slate-100">
            Worker-Only Workload (No Nginx or TLS)
          </h3>
          <p className="text-sm text-slate-300">
            Background worker applications do not expose HTTP endpoints or require ACME TLS certificates.
          </p>
        </div>
      </div>
    );
  }

  const handleAddUpstream = () => {
    const address = newUpstreamAddr.trim();
    if (!address) return;
    const weight = Math.max(1, Number.parseInt(newUpstreamWeight, 10) || 1);
    onChange({
      proxyUpstreams: [
        ...draft.proxyUpstreams,
        {
          id: `up-${Date.now()}-${draft.proxyUpstreams.length}`,
          address,
          weight,
          maxFails: 3,
          failTimeoutSec: 30,
        },
      ],
    });
    setNewUpstreamAddr('');
    setNewUpstreamWeight('1');
  };

  const handleRemoveUpstream = (id: string) => {
    onChange({
      proxyUpstreams: draft.proxyUpstreams.filter((u) => u.id !== id),
    });
  };

  const handleAddStaticPath = () => {
    const prefix = newStaticPrefix.trim();
    const fsPath = newStaticPath.trim();
    if (!prefix || !fsPath) return;
    onChange({
      staticPaths: [
        ...draft.staticPaths,
        {
          id: `sp-${Date.now()}-${draft.staticPaths.length}`,
          urlPrefix: prefix.startsWith('/') ? prefix : `/${prefix}`,
          filesystemPath: fsPath,
        },
      ],
    });
    setNewStaticPrefix('');
    setNewStaticPath('');
  };

  const handleRemoveStaticPath = (id: string) => {
    onChange({
      staticPaths: draft.staticPaths.filter((p) => p.id !== id),
    });
  };

  return (
    <div className="space-y-6">
      {/* Automated ACME TLS & HTTPS Security */}
      <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/50 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
            <Lock className="h-4 w-4 text-emerald-400" aria-hidden="true" />
            <span>Automated ACME TLS & HTTPS</span>
          </div>
          <StatusBadge
            status={draft.enableTls ? 'verified' : 'warning'}
            label={
              draft.enableTls
                ? `ACME ${draft.acmeChallenge.toUpperCase()}`
                : 'TLS Disabled'
            }
          />
        </div>

        <label className="inline-flex cursor-pointer items-center gap-2 text-sm text-slate-200">
          <input
            id="wizard-enable-tls"
            type="checkbox"
            checked={draft.enableTls}
            onChange={(e) => onChange({ enableTls: e.target.checked })}
            className="h-4 w-4 rounded border-slate-600 bg-slate-950 text-emerald-500"
          />
          <span>Enable Automated ACME TLS (Let&apos;s Encrypt / Pebble)</span>
        </label>

        {draft.enableTls && (
          <div className="space-y-4 border-t border-slate-800/80 pt-3">
            <div className="grid gap-4 sm:grid-cols-2">
              <div className="space-y-1.5">
                <label
                  htmlFor="wizard-acme-challenge"
                  className="block text-xs font-medium uppercase tracking-wider text-slate-400"
                >
                  ACME Challenge Method
                </label>
                <select
                  id="wizard-acme-challenge"
                  value={draft.acmeChallenge}
                  onChange={(e) =>
                    onChange({
                      acmeChallenge: e.target.value as AcmeChallengeType,
                    })
                  }
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
                >
                  <option value="http-01">HTTP-01 (Zero-Config Default)</option>
                  <option value="dns-01">
                    DNS-01 (RFC 2136 / Webhook — Required for Wildcards)
                  </option>
                </select>
              </div>

              {draft.acmeChallenge === 'dns-01' && (
                <div className="space-y-1.5">
                  <label
                    htmlFor="wizard-dns-provider"
                    className="block text-xs font-medium uppercase tracking-wider text-slate-400"
                  >
                    DNS-01 Challenge Provider
                  </label>
                  <select
                    id="wizard-dns-provider"
                    value={draft.dnsProvider}
                    onChange={(e) =>
                      onChange({
                        dnsProvider: e.target.value as DnsProviderType,
                      })
                    }
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
                  >
                    <option value="rfc2136">RFC 2136 (TSIG Dynamic DNS)</option>
                    <option value="webhook">Webhook DNS Challenge Provider</option>
                  </select>
                </div>
              )}
            </div>

            {draft.acmeChallenge === 'dns-01' && (
              <div className="grid gap-4 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <label
                    htmlFor="wizard-dns-endpoint"
                    className="block text-xs font-medium uppercase tracking-wider text-slate-400"
                  >
                    DNS Provider Endpoint
                  </label>
                  <input
                    id="wizard-dns-endpoint"
                    type="text"
                    value={draft.dnsEndpoint}
                    onChange={(e) => onChange({ dnsEndpoint: e.target.value })}
                    placeholder={
                      draft.dnsProvider === 'rfc2136'
                        ? 'ns1.acme.example:53'
                        : 'https://dns-webhook.acme.example/challenge'
                    }
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100"
                  />
                </div>
                <div className="space-y-1.5">
                  <label
                    htmlFor="wizard-dns-zone"
                    className="block text-xs font-medium uppercase tracking-wider text-slate-400"
                  >
                    Authoritative DNS Zone
                  </label>
                  <input
                    id="wizard-dns-zone"
                    type="text"
                    value={draft.dnsZone}
                    onChange={(e) => onChange({ dnsZone: e.target.value })}
                    placeholder="acme.example."
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100"
                  />
                </div>
              </div>
            )}

            <div className="flex flex-wrap gap-6">
              <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-slate-300">
                <input
                  id="wizard-https-redirect"
                  type="checkbox"
                  checked={draft.httpsRedirect}
                  onChange={(e) => onChange({ httpsRedirect: e.target.checked })}
                  className="h-4 w-4 rounded border-slate-600 bg-slate-950 text-sky-500"
                />
                <span>Force HTTPS Redirect (HTTP 301)</span>
              </label>

              <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-slate-300">
                <input
                  id="wizard-enable-hsts"
                  type="checkbox"
                  checked={draft.enableHsts}
                  onChange={(e) => onChange({ enableHsts: e.target.checked })}
                  className="h-4 w-4 rounded border-slate-600 bg-slate-950 text-sky-500"
                />
                <span>Enable HSTS (Strict-Transport-Security)</span>
              </label>
            </div>
          </div>
        )}
      </div>

      {/* WebSocket / gRPC Toggles (Hidden for Static) */}
      {(visibility.supportsWebSockets || visibility.supportsGrpc) && (
        <div className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/50 p-4">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
            <Globe className="h-4 w-4 text-sky-400" aria-hidden="true" />
            <span>Nginx Protocol Proxying</span>
          </div>

          <div className="flex flex-wrap gap-6">
            {visibility.supportsWebSockets && (
              <label className="inline-flex cursor-pointer items-center gap-2 text-sm text-slate-200">
                <input
                  id="wizard-enable-websockets"
                  type="checkbox"
                  checked={draft.enableWebSockets}
                  onChange={(e) =>
                    onChange({ enableWebSockets: e.target.checked })
                  }
                  className="h-4 w-4 rounded border-slate-600 bg-slate-950 text-sky-500"
                />
                <span>WebSocket Proxying (Upgrade / Connection headers)</span>
              </label>
            )}

            {visibility.supportsGrpc && (
              <label className="inline-flex cursor-pointer items-center gap-2 text-sm text-slate-200">
                <input
                  id="wizard-enable-grpc"
                  type="checkbox"
                  checked={draft.enableGrpc}
                  onChange={(e) => onChange({ enableGrpc: e.target.checked })}
                  className="h-4 w-4 rounded border-slate-600 bg-slate-950 text-sky-500"
                />
                <span>gRPC Proxying (HTTP/2 grpc_pass)</span>
              </label>
            )}
          </div>
        </div>
      )}

      {/* Static Website Specific Options (ONLY for static) */}
      {visibility.supportsSpaFallback && (
        <div
          data-testid="static-nginx-options"
          className="space-y-3 rounded-xl border border-sky-500/30 bg-sky-950/15 p-4"
        >
          <div className="text-xs font-semibold uppercase tracking-wider text-sky-200">
            Static Website & SPA Delivery
          </div>
          <div className="space-y-2.5">
            <label className="flex cursor-pointer items-center gap-2.5 text-sm text-slate-200">
              <input
                id="wizard-spa-fallback"
                type="checkbox"
                checked={draft.spaFallback}
                onChange={(e) => onChange({ spaFallback: e.target.checked })}
                className="h-4 w-4 rounded border-slate-600 bg-slate-950 text-sky-500"
              />
              <span>
                SPA Fallback (<code className="font-mono text-xs">try_files $uri $uri/ /index.html</code>)
              </span>
            </label>
            <label className="flex cursor-pointer items-center gap-2.5 text-sm text-slate-200">
              <input
                id="wizard-precompression"
                type="checkbox"
                checked={draft.enablePrecompression}
                onChange={(e) =>
                  onChange({ enablePrecompression: e.target.checked })
                }
                className="h-4 w-4 rounded border-slate-600 bg-slate-950 text-sky-500"
              />
              <span>Serve Brotli & Gzip pre-compressed assets</span>
            </label>
            <label className="flex cursor-pointer items-center gap-2.5 text-sm text-slate-200">
              <input
                id="wizard-immutable-cache"
                type="checkbox"
                checked={draft.immutableAssetCaching}
                onChange={(e) =>
                  onChange({ immutableAssetCaching: e.target.checked })
                }
                className="h-4 w-4 rounded border-slate-600 bg-slate-950 text-sky-500"
              />
              <span>Immutable hashed-asset Cache-Control headers</span>
            </label>
          </div>
        </div>
      )}

      {/* Reverse Proxy Upstream Pool & Rate Limiting (ONLY for proxy) */}
      {visibility.supportsProxyUpstreams && (
        <div
          data-testid="proxy-nginx-options"
          className="space-y-5 rounded-xl border border-indigo-500/30 bg-indigo-950/15 p-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-indigo-200">
              <Network className="h-4 w-4 text-indigo-400" aria-hidden="true" />
              <span>Load-Balanced Upstream Pool & Rate Limiting</span>
            </div>
            <StatusBadge
              status="active"
              label={`${draft.proxyUpstreams.length} upstream${draft.proxyUpstreams.length === 1 ? '' : 's'}`}
            />
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor="wizard-proxy-strategy"
              className="block text-xs font-medium uppercase tracking-wider text-slate-400"
            >
              Load-Balancing Strategy
            </label>
            <select
              id="wizard-proxy-strategy"
              value={draft.proxyStrategy}
              onChange={(e) =>
                onChange({
                  proxyStrategy: e.target.value as LoadBalanceStrategy,
                })
              }
              className="w-full max-w-xs rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
            >
              <option value="round_robin">Round Robin</option>
              <option value="least_conn">Least Connections (least_conn)</option>
              <option value="ip_hash">IP Hash (Sticky Sessions)</option>
            </select>
          </div>

          {/* Upstream Servers List */}
          <div className="space-y-2">
            {draft.proxyUpstreams.map((up) => (
              <div
                key={up.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/80 px-3 py-2 text-xs"
              >
                <div className="flex items-center gap-3 font-mono">
                  <span className="text-indigo-200">{up.address}</span>
                  <span className="text-slate-400">weight={up.weight}</span>
                  <span className="text-slate-400">
                    max_fails={up.maxFails} fail_timeout={up.failTimeoutSec}s
                  </span>
                </div>
                <button
                  type="button"
                  aria-label={`Remove upstream ${up.address}`}
                  onClick={() => handleRemoveUpstream(up.id)}
                  className="rounded p-1 text-slate-400 hover:bg-rose-950/50 hover:text-rose-300"
                >
                  <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </div>
            ))}

            <div className="grid gap-2 sm:grid-cols-12">
              <div className="sm:col-span-7">
                <label htmlFor="wizard-upstream-address" className="sr-only">
                  Upstream Server Address
                </label>
                <input
                  id="wizard-upstream-address"
                  type="text"
                  value={newUpstreamAddr}
                  onChange={(e) => setNewUpstreamAddr(e.target.value)}
                  placeholder="10.0.1.11:8080"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100"
                />
              </div>
              <div className="sm:col-span-2">
                <label htmlFor="wizard-upstream-weight" className="sr-only">
                  Upstream Weight
                </label>
                <input
                  id="wizard-upstream-weight"
                  type="number"
                  min={1}
                  value={newUpstreamWeight}
                  onChange={(e) => setNewUpstreamWeight(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-100"
                />
              </div>
              <div className="sm:col-span-3">
                <button
                  type="button"
                  onClick={handleAddUpstream}
                  className="inline-flex w-full items-center justify-center gap-1 rounded-lg border border-indigo-500/40 bg-indigo-500/15 px-3 py-1.5 text-xs font-semibold text-indigo-200 hover:bg-indigo-500/25"
                >
                  <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Add Upstream</span>
                </button>
              </div>
            </div>
          </div>

          {/* Rate Limiting (limit_req_zone) */}
          <div className="space-y-3 border-t border-indigo-500/20 pt-3">
            <label className="inline-flex cursor-pointer items-center gap-2 text-sm text-slate-200">
              <input
                id="wizard-rate-limit-toggle"
                type="checkbox"
                checked={draft.proxyRateLimitEnabled}
                onChange={(e) =>
                  onChange({ proxyRateLimitEnabled: e.target.checked })
                }
                className="h-4 w-4 rounded border-slate-600 bg-slate-950 text-indigo-500"
              />
              <span>Enable Nginx Rate Limiting (limit_req_zone)</span>
            </label>

            {draft.proxyRateLimitEnabled && (
              <div className="grid gap-4 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <label
                    htmlFor="wizard-rate-limit-rps"
                    className="block text-xs font-medium uppercase tracking-wider text-slate-400"
                  >
                    Rate Limit (requests / sec)
                  </label>
                  <input
                    id="wizard-rate-limit-rps"
                    type="number"
                    min={1}
                    value={draft.proxyRateLimitRps === 0 ? '' : draft.proxyRateLimitRps}
                    onChange={(e) => {
                      const parsed = Number.parseInt(e.target.value, 10);
                      onChange({
                        proxyRateLimitRps:
                          Number.isFinite(parsed) && parsed >= 0 ? parsed : 0,
                      });
                    }}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100"
                  />
                </div>
                <div className="space-y-1.5">
                  <label
                    htmlFor="wizard-rate-limit-burst"
                    className="block text-xs font-medium uppercase tracking-wider text-slate-400"
                  >
                    Burst Capacity
                  </label>
                  <input
                    id="wizard-rate-limit-burst"
                    type="number"
                    min={0}
                    value={draft.proxyRateLimitBurst}
                    onChange={(e) => {
                      const parsed = Number.parseInt(e.target.value, 10);
                      onChange({
                        proxyRateLimitBurst:
                          Number.isFinite(parsed) && parsed >= 0 ? parsed : 0,
                      });
                    }}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100"
                  />
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Custom /static/ & /media/ Paths (ONLY for python & php) */}
      {visibility.supportsStaticPaths && (
        <div
          data-testid="static-media-paths"
          className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/50 p-4"
        >
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
            <FolderCode className="h-4 w-4 text-sky-400" aria-hidden="true" />
            <span>Direct Nginx /static/ & /media/ Asset Paths</span>
          </div>

          <div className="space-y-2">
            {draft.staticPaths.map((sp) => (
              <div
                key={sp.id}
                className="flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2 font-mono text-xs"
              >
                <div>
                  <span className="text-sky-300">{sp.urlPrefix}</span>
                  <span className="mx-2 text-slate-500">&rarr;</span>
                  <span className="text-slate-300">{sp.filesystemPath}</span>
                </div>
                <button
                  type="button"
                  aria-label={`Remove path ${sp.urlPrefix}`}
                  onClick={() => handleRemoveStaticPath(sp.id)}
                  className="rounded p-1 text-slate-400 hover:bg-rose-950/50 hover:text-rose-300"
                >
                  <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </div>
            ))}
          </div>

          <div className="grid gap-2 sm:grid-cols-12">
            <input
              id="wizard-static-url-prefix"
              type="text"
              aria-label="Static URL Prefix"
              value={newStaticPrefix}
              onChange={(e) => setNewStaticPrefix(e.target.value)}
              placeholder="/media/"
              className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-100 sm:col-span-4"
            />
            <input
              id="wizard-static-fs-path"
              type="text"
              aria-label="Static Filesystem Path"
              value={newStaticPath}
              onChange={(e) => setNewStaticPath(e.target.value)}
              placeholder="/srv/apps/app/shared/media/"
              className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-100 sm:col-span-6"
            />
            <button
              type="button"
              onClick={handleAddStaticPath}
              className="inline-flex items-center justify-center gap-1 rounded-lg border border-sky-500/40 bg-sky-500/15 px-3 py-1.5 text-xs font-semibold text-sky-200 hover:bg-sky-500/25 sm:col-span-2"
            >
              <Plus className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Add</span>
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
