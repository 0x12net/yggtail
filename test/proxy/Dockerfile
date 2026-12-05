FROM debian:bookworm
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends nginx-light libnginx-mod-stream openssl iproute2 iputils-ping curl jq ca-certificates && rm -rf /var/lib/apt/lists/*
