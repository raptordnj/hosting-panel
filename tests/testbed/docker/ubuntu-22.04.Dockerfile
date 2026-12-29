FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive \
    container=docker

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        systemd \
        systemd-sysv \
        dbus \
        nginx \
        ca-certificates \
        curl \
        git \
        acl \
        openssl \
        gnupg \
        tar \
        gzip \
        procps \
        iproute2 \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Mask container-incompatible hardware/TTY units so systemd reaches multi-user.target cleanly.
RUN systemctl mask \
        dev-hugepages.mount \
        sys-fs-fuse-connections.mount \
        systemd-remount-fs.service \
        systemd-udevd.service \
        systemd-udevd-kernel.socket \
        systemd-udevd-control.socket \
        getty.target \
        console-getty.service \
        systemd-logind.service || true

# Prepare platform directories with strict least-privilege defaults.
RUN install -d -m 0755 /srv/apps /opt/runtimes /etc/nginx/conf.d/platform-managed \
    && install -d -m 0750 /etc/platform/secrets /var/lib/hosting-panel/nginx-staging \
    && printf 'd /run/hosting-panel 0750 root root -\nd /run/hosting-panel/locks 0750 root root -\n' \
        > /etc/tmpfiles.d/hosting-panel.conf \
    && printf 'include /etc/nginx/conf.d/platform-managed/*.conf;\n' \
        > /etc/nginx/conf.d/00-platform-managed.conf \
    && rm -f /etc/nginx/sites-enabled/default \
    && nginx -t \
    && systemctl enable nginx.service

VOLUME ["/sys/fs/cgroup"]

STOPSIGNAL SIGRTMIN+3

CMD ["/sbin/init"]
