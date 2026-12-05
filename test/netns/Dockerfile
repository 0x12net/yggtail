FROM debian:bookworm
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends iproute2 nftables jq python3 iputils-ping conntrack dnsutils procps kmod ca-certificates && rm -rf /var/lib/apt/lists/*
