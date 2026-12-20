#!/usr/bin/env bash
# Run all three real init-system checks, or select e.g. "run.sh busybox".
# YGGTAIL_APK=<file.apk> (with SHA256SUMS next to it) checks OpenRC with the
# Alpine package installed instead of the mounted binary and init script.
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
    binary=(-v "$work/yggtail:/usr/bin/yggtail:ro")
    case "$kind" in
        systemd)
            # PID 1 owns a private cgroup hierarchy. Never --privileged: a privileged
            # systemd guest takes over the host console and kills the desktop session.
            flags+=(-t --cap-add SYS_ADMIN --cgroupns private --tmpfs /run --tmpfs /tmp --tmpfs /run/lock
                -v "$repo/contrib/systemd/yggtail@.service:/etc/systemd/system/yggtail@.service:ro") ;;
        openrc)
            if [[ -n ${YGGTAIL_APK:-} ]]; then
                # No long-term key: the checksum is the trust anchor.
                (cd "$(dirname "$YGGTAIL_APK")" && grep "  $(basename "$YGGTAIL_APK")\$" SHA256SUMS | sha256sum -c -)
                flags+=(-v "$(realpath "$YGGTAIL_APK"):/pkg/yggtail.apk:ro")
                binary=()
            else
                flags+=(-v "$repo/contrib/openrc/yggtail:/etc/init.d/yggtail:ro")
            fi ;;
        busybox)
            flags+=(-v "$repo/contrib/busybox-init/S42yggtail:/etc/init.d/S42yggtail:ro") ;;
        *) echo "Unknown init system: $kind" >&2; exit 2 ;;
    esac
    image=$(docker build -q --target "$kind" test/init)
    guest=$(docker run -d "${flags[@]}" -v "$work:/fixtures:ro" "${binary[@]}" \
        -v "$repo/test/init/check.sh:/check.sh:ro" \
        -v "$repo/test/init/sandbox.sh:/sandbox.sh:ro" "$image")
    if [[ $kind == openrc && -n ${YGGTAIL_APK:-} ]]; then
        # Checked against SHA256SUMS above; its dependencies are in the image.
        docker exec "$guest" sh -ec 'apk add --no-network --allow-untrusted /pkg/yggtail.apk
            getent group yggtail
            test -x /usr/bin/yggtail && test -x /etc/init.d/yggtail
            test "$(stat -c %a /var/lib/yggtail)" = 700 && test -d /etc/yggtail
            yggtail config default | cmp - /usr/share/doc/yggtail/config.example.hjson'
    elif [[ $kind == openrc ]]; then
        docker exec "$guest" addgroup -S yggtail
    fi
    checks=(check.sh)
    # BusyBox runs the daemon unsandboxed, so there is nothing to verify there.
    if [[ $kind != busybox ]]; then checks+=(sandbox.sh); fi
    for check in "${checks[@]}"; do
        if timeout 100 docker exec "$guest" /bin/sh "/$check" "$kind"; then continue; fi
        docker logs --tail 100 "$guest" >&2
        if [[ $kind == systemd ]]; then docker exec "$guest" journalctl -b -u 'yggtail@*' -u systemd-resolved --no-pager >&2 || true; fi
        exit 1
    done
    if [[ $kind == openrc && -n ${YGGTAIL_APK:-} ]]; then
        # Removing the package stops and disables every instance, state stays.
        # check.sh stopped both services: start one again so removal must stop it.
        docker exec "$guest" sh -ec 'rc-service yggtail.a1b2c3 start >/dev/null
            grep -qx yggtail /proc/[0-9]*/comm
            apk del --no-network yggtail >/dev/null
            if grep -qx yggtail /proc/[0-9]*/comm; then echo "yggtail still running" >&2; exit 1; fi
            if ls /etc/runlevels/*/yggtail.* >/dev/null 2>&1; then echo "still in a runlevel" >&2; exit 1; fi
            test -e /var/lib/yggtail/a1b2c3/node.key'
        checks+=(removal)
    fi
    docker rm -f "$guest" >/dev/null
    guest=
    echo "$kind passed: ${checks[*]}"
done
