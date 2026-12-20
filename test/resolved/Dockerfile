FROM debian:bookworm@sha256:b67460dbc208490b4a9bc304fbf64bdbba683ac535343686e2fe5639eeffd9e6
ENV container=docker
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends systemd systemd-resolved libnss-resolve dbus iproute2 dnsmasq-base procps python3 && rm -rf /var/lib/apt/lists/*
# The guest runs without --privileged, so it sees no host devices (VTs, console,
# input). Docker mounts its private cgroup namespace read-only; make it writable
# for systemd. Units that drive terminals are masked as a second barrier.
RUN printf '#!/bin/sh\nset -e\nmount -o remount,rw /sys/fs/cgroup\nexec /lib/systemd/systemd\n' > /usr/local/sbin/guest-init \
    && chmod 755 /usr/local/sbin/guest-init \
    && systemctl mask getty.target console-getty.service systemd-logind.service systemd-vconsole-setup.service
STOPSIGNAL SIGRTMIN+3
CMD ["/usr/local/sbin/guest-init"]
