FROM debian:bookworm
ENV container=docker
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends systemd systemd-resolved dbus iproute2 dnsmasq-base procps python3 && rm -rf /var/lib/apt/lists/*
CMD ["/lib/systemd/systemd"]
