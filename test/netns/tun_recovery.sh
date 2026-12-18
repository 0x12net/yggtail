#!/usr/bin/env bash
# Task 18.16: deleting a node's tun interface closes tun and DNS, shows
# tun_error in status, and the one-minute service retry rebuilds the
# interface; the mesh address answers again.
set -euo pipefail
bin=${1:?expected yggtail binary}
work=${2:?expected temporary directory}
here=$(cd "$(dirname "$0")" && pwd)
prefix="yt-tun-$$"
nodes=(pub1 a1)
declare -A pid
stop(){
    for p in "${pid[@]}"; do kill "$p" 2>/dev/null || true; done
    for p in "${pid[@]}"; do wait "$p" || true; done
    pid=()
}
cleanup(){
    local code=$?
    stop
    if ((code)); then tail -n 35 "$work"/*.log >&2 || true; fi
    "$here/topology.sh" down "$prefix"
}
"$here/topology.sh" up "$prefix" persistent
trap cleanup EXIT
node(){ local n=$1; shift; ip netns exec "$prefix-$n" "$here/node-exec.sh" "$work/$n" "$bin" "$@"; }
admin(){ "$bin" net "$@" --dir "$work/admin"; }
start(){
    local n=$1
    ip netns exec "$prefix-$n" "$here/node-exec.sh" "$work/$n" "$bin" run --id a1b2c3 >>"$work/$n.log" 2>&1 &
    pid[$n]=$!
}
poll(){
    local duration=$1; shift
    local deadline=$((SECONDS+duration))
    until "$@"; do
        if ((SECONDS>=deadline)); then echo "Timed out waiting for $*" >&2; return 1; fi
        sleep .5
    done
}
status(){ node "$1" status --json 2>/dev/null; }
address(){ status "$1" | jq -er .self.address; }
tun_failed(){ status "$1" | jq -e '.tun_error != null and .tun_error != ""' >/dev/null; }
tun_ok(){ status "$1" | jq -e '.state=="active" and (.tun_error // "") == ""' >/dev/null; }
reaches(){ ip netns exec "$prefix-$1" ping -6 -c1 -W2 "$2" >/dev/null 2>&1; }
printf '%s\n' 'test fixture passphrase' > "$work/pass"
mkdir "$work/admin"
admin init --id a1b2c3 --base-domain mesh.test
for n in "${nodes[@]}"; do
    mkdir -p "$work/$n"/{etc,lib,run}
    cp /etc/{group,passwd,nsswitch.conf} "$work/$n/etc/"
done
admin add-node --name pub1 --generate-key --address 203.0.113.10
admin add-node --name a1 --generate-key
for n in "${nodes[@]}"; do
    admin invite --name "$n" --passphrase-file "$work/pass" --out "$work/$n/node.invite" >/dev/null
    node "$n" join "$work/$n/node.invite" --passphrase-file "$work/pass" >/dev/null
    printf '%s\n' '{"firewall":"none","dns":{"enabled":false},"multicast":{"enabled":false}}' > "$work/$n/etc/yggtail/a1b2c3/config.hjson"
    start "$n"
done
poll 60 tun_ok pub1
poll 60 tun_ok a1
target=$(address pub1)
poll 60 reaches a1 "$target"

# Delete a1's tun interface under the running daemon.
ip -n "$prefix-a1" link del yggtail-a1b2c3
poll 10 tun_failed a1
grep -q "Tun yggtail-a1b2c3 failed" "$work/a1.log" || { echo "tun failure not logged" >&2; exit 1; }
# The service retry runs one minute after the failure.
poll 90 tun_ok a1
ip -n "$prefix-a1" link show yggtail-a1b2c3 >/dev/null
poll 30 reaches a1 "$target"
echo "tun rebuilt after the interface was deleted."
