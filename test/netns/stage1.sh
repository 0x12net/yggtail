#!/usr/bin/env bash
set -euo pipefail
bin=${1:?expected yggtail binary}
work=${2:?expected temporary working directory}
mode=${3:?expected NAT mode}
here=$(cd "$(dirname "$0")" && pwd)
prefix="yt-mvp-$$"
nodes=(pub1 a1 a2 b1)
pids=()
cleanup() {
    local status=$?
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    for pid in "${pids[@]}"; do wait "$pid" 2>/dev/null || true; done
    if ((status != 0)); then
        for log in "$work"/*.log; do
            [[ -f $log ]] && { echo "$log"; tail -n 45 "$log"; }
        done
    fi
    "$here/topology.sh" down "$prefix"
}
"$here/topology.sh" up "$prefix" "$mode"
trap cleanup EXIT
mkdir "$work/admin"
for n in "${nodes[@]}" inet; do
    mkdir -p "$work/$n"/{etc,lib,run}
    cp /etc/{group,passwd,nsswitch.conf} "$work/$n/etc/"
done

node() {
    local n=$1
    shift
    ip netns exec "$prefix-$n" "$here/node-exec.sh" "$work/$n" "$bin" "$@"
}
admin() { "$bin" net "$@" --dir "$work/admin"; }
start() {
    local n=$1
    printf '%s\n' '{"firewall":"none","log_level":"debug","dns":{"enabled":false,"systemd_resolved":"off"}}' > "$work/$n/etc/yggtail/3c/config.hjson"
    ip netns exec "$prefix-$n" "$here/node-exec.sh" "$work/$n" "$bin" run --id 3c >"$work/$n.log" 2>&1 &
    pids+=("$!")
}
# All selected nodes must reach this revision within one shared deadline.
await_state() {
    local state=$1 serial=$2
    shift 2
    local deadline=$((SECONDS + 90))
    for n in "$@"; do
        local result=
        until result=$(node "$n" status --json 2>/dev/null) &&
              jq -e --arg s "$state" --argjson v "$serial" '.state == $s and .serial == $v and ($s != "pending" or .links_count == 0)' <<< "$result" >/dev/null; do
            if (( SECONDS >= deadline )); then
                echo "$n did not reach $state at serial $serial; last status: $result" >&2
                return 1
            fi
            sleep .3
        done
    done
}
serial() { admin verify --json | jq -er .serial; }
publish() {
    cp "$work/admin/network.signed" "$work/$1/update.signed"
    node "$1" net publish "$work/$1/update.signed"
}
declare -A pub addr
admin init --id 3c --base-domain test.lab
for n in "${nodes[@]}"; do
    pub[$n]=$(node "$n" keygen --out "$work/$n/node.key" --json | jq -er .key)
    admin add-node --name "$n" --key "${pub[$n]}"
done
first=$(serial)
cp "$work/admin/network.signed" "$work/pub1/first.signed"
node pub1 join --manifest "$work/pub1/first.signed" --key "$work/pub1/node.key" --no-start
start pub1
invite=$(admin invite --bootstrap tls://203.0.113.10:23100 --json | jq -er .invite)
for n in a1 a2 b1; do
    node "$n" join "$invite" --key "$work/$n/node.key" --no-start
    start "$n"
done
await_state active "$first" "${nodes[@]}"
for n in "${nodes[@]}"; do
    addr[$n]=$(node "$n" status --json | jq -er '.self.address | select(startswith("fd5a:"))')
done
ping_node() {
    local src=$1 dst=$2
    for attempt in {1..5}; do
        if ip netns exec "$prefix-$src" ping -6 -n -W 2 -c 1 "${addr[$dst]}" >/dev/null; then return 0; fi
    done
    echo "$src cannot reach $dst at ${addr[$dst]}" >&2
    return 1
}
for src in "${nodes[@]}"; do
    for dst in "${nodes[@]}"; do
        if [[ $src != "$dst" ]]; then
            ping_node "$src" "$dst"
        fi
    done
done

# Give an unaffiliated fifth node underlay reachability to all four listeners.
ip -n "$prefix-inet" addr add 203.0.113.1/24 dev br0
ip -n "$prefix-inet" route add 192.168.1.0/24 via 203.0.113.21
ip -n "$prefix-inet" route add 192.168.2.0/24 via 203.0.113.22
rogue_invite=$(admin invite --bootstrap tls://203.0.113.10:23100 --bootstrap tls://192.168.1.10:23100 --bootstrap tls://192.168.1.11:23100 --bootstrap tls://192.168.2.10:23100 --json | jq -er .invite)
node inet join "$rogue_invite" --no-start
start inet
deadline=$((SECONDS + 90))
for n in "${nodes[@]}"; do
    until grep -q 'key not allowed' "$work/$n.log"; do
        if (( SECONDS >= deadline )); then echo "$n never rejected the unlisted key" >&2; exit 1; fi
        sleep .3
    done
done
await_state pending 0 inet

# Keep a live ICMP stream across both transitions of the root rotation.
ip netns exec "$prefix-a1" ping -6 -n -i .3 "${addr[b1]}" > "$work/rotation.log" 2>&1 &
ping_pid=$!
pids+=("$ping_pid")
oldroot=$(jq -er '.sigs[0].key' "$work/admin/network.signed")
newroot=$("$bin" keygen --out "$work/admin/new.key" --json | jq -er .key)
admin root add "$newroot"
admin sign
publish a2
await_state active "$(serial)" "${nodes[@]}"
admin root remove "$oldroot"
admin sign --root-key "$work/admin/new.key"
publish b1
await_state active "$(serial)" "${nodes[@]}"
kill -INT "$ping_pid"
wait "$ping_pid"
grep -Eq ', 0(\.0+)?% packet loss' "$work/rotation.log"
unset 'pids[-1]'

admin remove-node --name b1 --root-key "$work/admin/new.key"
publish a1
revoked=$(serial)
await_state pending "$revoked" b1
await_state active "$revoked" pub1 a1 a2
if node pub1 net publish "$work/pub1/first.signed" >"$work/rollback.log" 2>&1; then
    echo "older manifest accepted" >&2
    exit 1
fi
# Prove rollback rejection by serial with a manifest signed by the current root.
cp "$work/a1/update.signed" "$work/pub1/before-add.signed"
admin add-node --name b1 --key "${pub[b1]}" --root-key "$work/admin/new.key"
publish pub1
await_state active "$(serial)" "${nodes[@]}"
if node pub1 net publish "$work/pub1/before-add.signed" >"$work/rollback.log" 2>&1; then
    echo "older serial accepted under current root" >&2
    exit 1
fi
ping_node b1 a1
