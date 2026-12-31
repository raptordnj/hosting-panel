// Hosting Panel Tier-2 Docker Apps Addon — Native ESM UI Entrypoint.
// Phase 3 (docker-apps-ui) replaces this lightweight placeholder with the full Calm UI.

export const ADDON_ID = 'docker-apps';
export const API_BASE = '/api/v1/addons/docker-apps';

export default function DockerAppsAddonView(props) {
  const React = globalThis.React;
  if (!React || typeof React.createElement !== 'function') {
    return null;
  }
  const title = props?.contribution?.title || 'Docker Apps';
  return React.createElement(
    'section',
    {
      'data-addon-id': ADDON_ID,
      'data-slot-id': props?.contribution?.slot || 'sidebar.primary',
      className:
        'rounded-xl border border-[var(--hp-border)] bg-[var(--hp-surface)] p-5 text-sm text-[var(--hp-text-secondary)]',
    },
    React.createElement(
      'h3',
      { className: 'text-base font-semibold text-[var(--hp-text-strong)]' },
      title,
    ),
    React.createElement(
      'p',
      { className: 'mt-1 text-xs' },
      'Docker Apps API is ready. Manage OCI images, Dockerfiles, and Compose stacks.',
    ),
  );
}

export const AddonView = DockerAppsAddonView;
