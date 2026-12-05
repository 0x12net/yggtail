#!/usr/bin/env bash
# Run all three real init-system checks, or select e.g. "run.sh busybox".
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
guest=
cleanup() {
    if [[ -n "$guest" ]]; then docker rm -f "$guest" >/dev/null || true; fi
    rm -rf "$work"
}
trap cleanup EXIT
cd "$repo"
CGO_ENABLED=0 go build -o "$work/yggtail" ./cmd/yggtail
key=$("$work/yggtail" keygen --out "$work/node.key" --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["key"])')
printf '%s\n' 'test fixture passphrase' > "$work/pass"
for id in a1b2c3 d4e5f6; do
    mkdir "$work/$id"
    "$work/yggtail" net init --dir "$work/$id" --id "$id" --base-domain mesh.test
    "$work/yggtail" net add-node --dir "$work/$id" --name testnode --key "$key"
    "$work/yggtail" net invite --dir "$work/$id" --name testnode --passphrase-file "$work/pass"
done

if [[ $# == 0 ]]; then set -- systemd openrc busybox; fi
for kind in "$@"; do
    flags=(--memory 512m --pids-limit 128 --device /dev/net/tun --cap-add NET_ADMIN)
    case "$kind" in
        systemd)
            # PID 1 owns a private cgroup hierarchy. Never --privileged: a privileged
            # systemd guest takes over the host console and kills the desktop session.
            flags+=(-t --cap-add SYS_ADMIN --cgroupns private --tmpfs /run --tmpfs /tmp --tmpfs /run/lock
                -v "$repo/contrib/systemd/yggtail@.service:/etc/systemd/system/yggtail@.service:ro") ;;
        openrc)
            flags+=(-v "$repo/contrib/openrc/yggtail:/etc/init.d/yggtail:ro") ;;
        busybox)
            flags+=(-v "$repo/contrib/busybox-init/S42yggtail:/etc/init.d/S42yggtail:ro") ;;
        *) echo "Unknown init system: $kind" >&2; exit 2 ;;
    esac
    image=$(docker build -q --target "$kind" test/init)
    guest=$(docker run -d "${flags[@]}" -v "$work:/fixtures:ro" \
        -v "$work/yggtail:/usr/bin/yggtail:ro" -v "$repo/test/init/check.sh:/check.sh:ro" \
        -v "$repo/test/init/sandbox.sh:/sandbox.sh:ro" "$image")
    checks=(check.sh)
    # BusyBox runs the daemon unsandboxed, so there is nothing to verify there.
    if [[ $kind != busybox ]]; then checks+=(sandbox.sh); fi
    for check in "${checks[@]}"; do
        if timeout 100 docker exec "$guest" /bin/sh "/$check" "$kind"; then continue; fi
        docker logs --tail 100 "$guest" >&2
        if [[ $kind == systemd ]]; then docker exec "$guest" journalctl -b -u 'yggtail@*' -u systemd-resolved --no-pager >&2 || true; fi
        exit 1
    done
    docker rm -f "$guest" >/dev/null
    guest=
    echo "$kind passed: ${checks[*]}"
done
