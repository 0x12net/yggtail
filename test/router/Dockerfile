FROM debian:bookworm
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends miniupnpd miniupnpd-nftables iproute2 nftables iputils-ping curl && rm -rf /var/lib/apt/lists/*
