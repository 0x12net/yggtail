#!/usr/bin/env bash
# Run against a private systemd and private network namespace.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
guest=
cleanup(){ if [[ -n "$guest" ]]; then docker rm -f "$guest" >/dev/null || true; fi; rm -rf "$work"; }
trap cleanup EXIT
(cd "$here/../.." && CGO_ENABLED=0 go test -tags resolved -c -o "$work/modes" ./test/resolved)
image=$(docker build -q "$here")
guest=$(docker run --privileged --memory 512m --pids-limit 128 --cgroupns private --tmpfs /run --tmpfs /tmp --tmpfs /run/lock -v "$work/modes:/modes:ro" -v "$here:/bench:ro" -d "$image")
timeout 90 docker exec "$guest" /bin/bash /bench/probe.sh
