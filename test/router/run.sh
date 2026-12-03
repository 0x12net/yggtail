#!/usr/bin/env bash
# A miniupnpd on natA maps the client listeners into an isolated WAN.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
(cd "$here/../.." && CGO_ENABLED=0 go test -c -tags mappingbench -o "$work/bench" ./src/yt/natt)
image=$(docker build -q "$here")
for mode in igd pmp; do
    docker run --rm --network none --privileged --memory 160m --pids-limit 64 \
       -v "$work/bench:/bench:ro" -v "$here/router.sh:/runbench:ro" "$image" /runbench "$mode"
done
