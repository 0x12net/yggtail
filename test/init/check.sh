#!/bin/sh
# Runs inside the fresh guest. Inputs are invite files made by run.sh.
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
    printf '%s\n' '{"firewall":"none","dns":{"enabled":false}}' > "/etc/yggtail/$id/config.hjson"
    # join only prints the start commands, indented, after its first line.
    yggtail join "/fixtures/$id/testnode.invite" --key /fixtures/node.key --passphrase-file /fixtures/pass > "/root/join-$id"
    sed -n 's/^  //p' "/root/join-$id" > "/root/start-$id"
done
# Nothing is enabled or started until the printed commands run.
if yggtail status --id a1b2c3 >/dev/null 2>&1; then exit 1; fi

case "$kind" in
    systemd)
        for id in a1b2c3 d4e5f6; do
            grep -qx "systemctl enable --now yggtail@$id" "/root/start-$id"
            sh -e "/root/start-$id"
            systemctl is-enabled "yggtail@$id.service"
        done ;;
    openrc)
        for id in a1b2c3 d4e5f6; do
            grep -qx "rc-service yggtail.$id start" "/root/start-$id"
            sh -e "/root/start-$id"
            test -L "/etc/runlevels/default/yggtail.$id"
        done ;;
    busybox)
        # One script starts every joined network.
        grep -qx /etc/init.d/S42yggtail' start' /root/start-a1b2c3
        sh -e /root/start-a1b2c3 ;;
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
