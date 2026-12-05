#!/bin/sh
# Runs inside the guest after check.sh, which joined a1b2c3 and stopped it.
# The sandboxed service must still create tun, apply nft and revoke conntrack,
# bind the resolver to port 53, register it in resolved (systemd) and stop cleanly.
set -eu
kind=$1
id=a1b2c3

status() { yggtail status --json --id "$id"; }
has() { status | tr -d " \n" | grep -Eq "$1"; }
wait_for() {
    for _ in $(seq 1 100); do
        if has "$1"; then return 0; fi
        sleep 0.1
    done
    echo "Instance $id: no match for $1" >&2
    status >&2 || true
    return 1
}

# The DNS integration key changed in task 6.13; pick the one this binary knows.
case "$kind" in systemd) mode=resolved ;; *) mode=off ;; esac
if grep -aqF 'json:"systemd_resolved"' /usr/bin/yggtail; then
    test "$mode" = resolved && mode=domains
    dns="\"systemd_resolved\":\"$mode\""
else
    dns="\"system\":\"$mode\""
fi
printf '{"firewall":"nftables","dns":{"enabled":true,%s}}\n' "$dns" > "/etc/yggtail/$id/config.hjson"

case "$kind" in
    systemd)
        systemctl is-active systemd-resolved
        systemctl start "yggtail@$id"
        pid=$(systemctl show -p MainPID --value "yggtail@$id") ;;
    openrc)
        rc-service "yggtail.$id" start
        pid=$(cat "/run/yggtail/$id.pid") ;;
    *) echo "No sandbox for $kind" >&2; exit 2 ;;
esac
wait_for '"state":"active"'

# Only CAP_NET_BIND_SERVICE (10) and CAP_NET_ADMIN (12) remain, without new privileges.
grep -Eq '^CapBnd:[[:space:]]+0+1400$' "/proc/$pid/status"
grep -Eq '^NoNewPrivs:[[:space:]]+1$' "/proc/$pid/status"
if test "$kind" = systemd; then grep -Eq '^Seccomp:[[:space:]]+2$' "/proc/$pid/status"; fi

test -e "/sys/class/net/yggtail-$id"
# A failed nft run or conntrack revocation refuses the start or sets acl_error.
wait_for '"acl":"nftables"'
wait_for '"acl_error":""'
nft list table inet "yggtail_$id" >/dev/null
wait_for '"listen":"\[[0-9a-f:]+\]:53"'
if test "$kind" = systemd; then
    wait_for '"registered":true'
    resolvectl domain "yggtail-$id" | grep -q 'mesh\.test'
    systemd-analyze security --no-pager "yggtail@$id.service"
fi

case "$kind" in
    systemd) systemctl stop "yggtail@$id" ;;
    openrc) rc-service "yggtail.$id" stop ;;
esac
test ! -S "/run/yggtail/$id.sock"
test ! -e "/sys/class/net/yggtail-$id"
if nft list table inet "yggtail_$id" >/dev/null 2>&1; then
    echo "nft table yggtail_$id survived the stop" >&2
    exit 1
fi
# ExecStopPost runs "yggtail dns restore" (task 6.13); judge the result only
# once the binary has that command.
if test "$kind" = systemd && yggtail dns restore --id "$id" >/dev/null 2>&1; then
    test "$(systemctl show -p Result --value "yggtail@$id")" = success
fi
