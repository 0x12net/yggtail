FROM debian:bookworm@sha256:b67460dbc208490b4a9bc304fbf64bdbba683ac535343686e2fe5639eeffd9e6
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends iproute2 nftables jq python3 iputils-ping conntrack dnsutils procps kmod ca-certificates && rm -rf /var/lib/apt/lists/*
