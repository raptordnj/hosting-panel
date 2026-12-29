FROM rockylinux:9

ENV container=docker

# Install systemd, nginx, platform prerequisites, and preserve full SELinux tooling
# (policycoreutils, policycoreutils-python-utils, libselinux-utils) so Enforcing
# policy management works identically on Rocky Linux 9 hosts and VMs.
RUN dnf -y install --allowerasing \
        systemd \
        dbus \
        nginx \
        ca-certificates \
        curl \
        git \
        acl \
        openssl \
        gnupg2 \
        tar \
        gzip \
        procps-ng \
        iproute \
        policycoreutils \
        policycoreutils-python-utils \
        libselinux-utils \
    && dnf clean all \
    && rm -rf /var/cache/dnf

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
    && nginx -t \
    && systemctl enable nginx.service

VOLUME ["/sys/fs/cgroup"]

STOPSIGNAL SIGRTMIN+3

CMD ["/sbin/init"]
