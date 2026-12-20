FROM debian:bookworm@sha256:b67460dbc208490b4a9bc304fbf64bdbba683ac535343686e2fe5639eeffd9e6 AS systemd
ENV container=docker
# nftables, dbus and resolved serve the sandbox check (sandbox.sh). The resolved
# package is only unpacked: its postinst replaces /etc/resolv.conf, which Docker
# bind-mounts during the build.
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends systemd kmod nftables iproute2 dbus libssl3 \
    && cd /tmp && apt-get download systemd-resolved && dpkg --unpack systemd-resolved_*.deb && rm systemd-resolved_*.deb \
    && systemd-sysusers && systemctl enable systemd-resolved.service \
    && rm -rf /var/lib/apt/lists/* && groupadd --system yggtail
# The guest runs without --privileged, so it sees no host devices (VTs, console,
# input). Docker mounts its private cgroup namespace read-only; make it writable
# for systemd. Units that drive terminals are masked as a second barrier.
RUN printf '#!/bin/sh\nset -e\nmount -o remount,rw /sys/fs/cgroup\nexec /lib/systemd/systemd\n' > /usr/local/sbin/guest-init \
    && chmod 755 /usr/local/sbin/guest-init \
    && systemctl mask getty.target console-getty.service systemd-logind.service systemd-vconsole-setup.service
STOPSIGNAL SIGRTMIN+3
CMD ["/usr/local/sbin/guest-init"]

FROM alpine:3@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS openrc
RUN apk add --no-cache openrc nftables iproute2
# Supply a real PID 1 to reap background services.
CMD ["/sbin/init"]

FROM debian:bookworm@sha256:b67460dbc208490b4a9bc304fbf64bdbba683ac535343686e2fe5639eeffd9e6 AS busybox
RUN apt-get update && apt-get install -y --no-install-recommends busybox-static iproute2 && rm -rf /var/lib/apt/lists/* && groupadd --system yggtail \
    && mkdir -p /busybox && /bin/busybox --install -s /busybox \
    && printf '::sysinit:/bin/true\n::shutdown:/etc/init.d/S42yggtail stop\n' > /etc/inittab
ENV PATH=/busybox:/usr/bin:/sbin:/bin
CMD ["/bin/busybox","init"]
