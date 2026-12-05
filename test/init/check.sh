#!/bin/sh
# Runs inside the fresh guest. Inputs are offline, locally trusted manifests.
set -eu
kind=$1

case "$kind" in
    openrc)
        # Containers skip sysinit's mounts, which Docker already provides.
        mkdir -p /run/openrc
        touch /run/openrc/softlevel
        ;;
    busybox)
        test "$(command -v start-stop-daemon)" = /busybox/start-stop-daemon
        ;;
esac

active() {
    id=$1
    for _ in $(seq 1 100); do
        if yggtail status --json --id "$id" 2>/dev/null | grep -Eq '"state"[[:space:]]*:[[:space:]]*"active"'; then
            return 0
        fi
        sleep 0.1
    done
    echo "Instance $id failed to become active" >&2
    yggtail status --json --id "$id" >&2
    return 1
}

for id in a1b2c3 d4e5f6; do
    mkdir -p "/etc/yggtail/$id"
    printf '%s\n' '{"firewall":"none","dns":{"enabled":false,"systemd_resolved":"off"}}' > "/etc/yggtail/$id/config.hjson"
    yggtail join --manifest "/fixtures/$id/network.signed" --key /fixtures/node.key
done

case "$kind" in
    systemd)
        for id in a1b2c3 d4e5f6; do systemctl is-enabled "yggtail@$id.service"; done ;;
    openrc)
        for id in a1b2c3 d4e5f6; do test -L "/etc/runlevels/default/yggtail.$id"; done ;;
    busybox)
        /etc/init.d/S42yggtail start ;;
esac
for id in a1b2c3 d4e5f6; do active "$id"; done

case "$kind" in
    systemd)
        systemctl restart yggtail@a1b2c3
        active a1b2c3
        systemctl stop yggtail@a1b2c3 yggtail@d4e5f6 ;;
    openrc)
        rc-service yggtail.a1b2c3 restart
        active a1b2c3
        for id in a1b2c3 d4e5f6; do rc-service "yggtail.$id" stop; done ;;
    busybox)
        /etc/init.d/S42yggtail restart
        for id in a1b2c3 d4e5f6; do active "$id"; done
        /etc/init.d/S42yggtail stop ;;
esac
for id in a1b2c3 d4e5f6; do
    test ! -S "/run/yggtail/$id.sock"
    test ! -e "/sys/class/net/yggtail-$id"
    if yggtail status --id "$id" >/dev/null 2>&1; then exit 1; fi
done
