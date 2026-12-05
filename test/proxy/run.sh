#!/usr/bin/env bash
# A node behind nginx "stream" + "ssl_preread" shares TCP 443 with an HTTPS
# site; a second node reaches it only through tls://vpn.test:443 (task 6.0).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
(cd "$here/../.." && CGO_ENABLED=0 go build -o "$work/yggtail" ./cmd/yggtail)
image=$(docker build -q "$here")
docker run --rm --network none --privileged --memory 256m --pids-limit 128 \
    -v "$work/yggtail:/usr/bin/yggtail:ro" -v "$here/proxy.sh:/runbench:ro" "$image" /runbench
echo "SNI passthrough bench passed"
