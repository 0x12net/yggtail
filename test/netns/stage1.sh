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
    printf '%s\n' '{"firewall":"none","log_level":"debug","dns":{"enabled":false}}' > "$work/$n/etc/yggtail/a1b2c3/config.hjson"
    ip netns exec "$prefix-$n" "$here/node-exec.sh" "$work/$n" "$bin" run --id a1b2c3 >"$work/$n.log" 2>&1 &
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
pass="$work/pass"
printf '%s\n' 'test fixture passphrase' > "$pass"
# invite_for <admin function> <node> <invite file> [net invite options]
invite_for() { local a=$1 n=$2 file=$3; shift 3; "$a" invite --name "$n" --passphrase-file "$pass" --out "$file" "$@" >/dev/null; }
publish() {
    cp "$work/admin/network.signed" "$work/$1/update.signed"
    node "$1" net publish --local "$work/$1/update.signed"
}
declare -A pub addr
admin init --id a1b2c3 --base-domain test.lab
for n in "${nodes[@]}"; do
    pub[$n]=$(node "$n" keygen --out "$work/$n/node.key" --json | jq -er .key)
    admin add-node --name "$n" --key "${pub[$n]}"
done
first=$(serial)
cp "$work/admin/network.signed" "$work/pub1/first.signed"
invite_for admin pub1 "$work/pub1/pub1.invite"
node pub1 join "$work/pub1/pub1.invite" --key-file "$work/pub1/node.key" --passphrase-file "$pass"
start pub1
for n in a1 a2 b1; do
    invite_for admin "$n" "$work/$n/$n.invite" --bootstrap tls://203.0.113.10:23235
    node "$n" join "$work/$n/$n.invite" --key-file "$work/$n/node.key" --passphrase-file "$pass"
    start "$n"
done
await_state active "$first" "${nodes[@]}"
for n in "${nodes[@]}"; do
    addr[$n]=$(node "$n" status --json | jq -er '.self.address | select(startswith("fda1:b2c3:"))')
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

# Task 6.15: a second network on the same four machines. Each instance has its
# own id, port (0x5a00 + last id byte), tun, address prefix and key.
second=d4e5f6
second_pids=()
mkdir "$work/admin2"
admin2() { "$bin" net "$@" --dir "$work/admin2"; }
admin2 init --id "$second" --base-domain second.lab
for n in "${nodes[@]}"; do
    key2=$(node "$n" keygen --out "$work/$n/node2.key" --json | jq -er .key)
    admin2 add-node --name "$n" --key "$key2"
done
invite_for admin2 pub1 "$work/pub1/second.invite"
node pub1 join "$work/pub1/second.invite" --key-file "$work/pub1/node2.key" --passphrase-file "$pass"
for n in a1 a2 b1; do
    invite_for admin2 "$n" "$work/$n/second.invite" --bootstrap tls://203.0.113.10:$((0x5af6))
    node "$n" join "$work/$n/second.invite" --key-file "$work/$n/node2.key" --passphrase-file "$pass"
done
for n in "${nodes[@]}"; do
    printf '%s\n' '{"firewall":"nftables","log_level":"debug","dns":{"enabled":false}}' > "$work/$n/etc/yggtail/$second/config.hjson"
    ip netns exec "$prefix-$n" "$here/node-exec.sh" "$work/$n" "$bin" run --id "$second" >"$work/$n-$second.log" 2>&1 &
    second_pids+=("$!")
done
declare -A addr2
deadline=$((SECONDS + 90))
for n in "${nodes[@]}"; do
    until result=$(node "$n" status --id "$second" --json 2>/dev/null) && jq -e '.state == "active" and .links_count > 0' <<< "$result" >/dev/null; do
        if (( SECONDS >= deadline )); then echo "$n did not join the second network: $result" >&2; exit 1; fi
        sleep .3
    done
    addr2[$n]=$(jq -er '.self.address | select(startswith("fdd4:e5f6:"))' <<< "$result")
    for route in "yggtail-$second fdd4:e5f6::/32" "yggtail-a1b2c3 fda1:b2c3::/32"; do
        set -- $route
        until ip -n "$prefix-$n" -6 route show dev "$1" 2>/dev/null | grep -q "^$2 "; do
            if (( SECONDS >= deadline )); then echo "$n: no route $2 on $1" >&2; ip -n "$prefix-$n" -6 route >&2; exit 1; fi
            sleep .3
        done
    done
    ip netns exec "$prefix-$n" nft list table inet "yggtail_$second" >/dev/null
done
for src in "${nodes[@]}"; do
    for dst in "${nodes[@]}"; do
        [[ $src == "$dst" ]] && continue
        ok=
        for attempt in {1..5}; do
            if ip netns exec "$prefix-$src" ping -6 -n -W 2 -c 1 "${addr2[$dst]}" >/dev/null; then ok=1; break; fi
        done
        [[ -n $ok ]] || { echo "$src cannot reach $dst in the second network" >&2; exit 1; }
    done
done
# The first network keeps working, and no link of either network runs over
# the other network's overlay addresses.
ping_node a1 b1
ping_node b1 pub1
for n in "${nodes[@]}"; do
    node "$n" peers --id "$second" --json | jq -e 'all(.[]; (.remote_addr // "") | test("fda1:b2c3:|fdd4:e5f6:") | not)' >/dev/null
    node "$n" peers --id a1b2c3 --json | jq -e 'all(.[]; (.remote_addr // "") | test("fda1:b2c3:|fdd4:e5f6:") | not)' >/dev/null
done
for pid in "${second_pids[@]}"; do kill "$pid"; done
for pid in "${second_pids[@]}"; do wait "$pid" || true; done
# Later steps address the first network without --id.
for n in "${nodes[@]}"; do rm -rf "$work/$n/etc/yggtail/$second" "$work/$n/lib/yggtail/$second"; done

# Give an unaffiliated fifth node underlay reachability to all four listeners.
ip -n "$prefix-inet" addr add 203.0.113.1/24 dev br0
ip -n "$prefix-inet" route add 192.168.1.0/24 via 203.0.113.21
ip -n "$prefix-inet" route add 192.168.2.0/24 via 203.0.113.22
# Its own admin signs a manifest of the same network id with another root key,
# so the members never list its key.
mkdir "$work/rogue"
rogue() { "$bin" net "$@" --dir "$work/rogue"; }
rogue init --id a1b2c3 --base-domain test.lab >/dev/null
rogue add-node --name inet --generate-key >/dev/null
invite_for rogue inet "$work/inet/inet.invite" --bootstrap tls://203.0.113.10:23235 --bootstrap tls://192.168.1.10:23235 --bootstrap tls://192.168.1.11:23235 --bootstrap tls://192.168.2.10:23235
node inet join "$work/inet/inet.invite" --passphrase-file "$pass"
start inet
# A member verifies the dialer's proof before it proves its own key, and the
# rogue, pending on its own manifest, refuses every member before it proves
# anything (spec 11 item 1): each of its dials ends with its own refusal.
deadline=$((SECONDS + 90))
for host in 203.0.113.10 192.168.1.10 192.168.1.11 192.168.2.10; do
    until grep -q "Link $host:23235 error: key not allowed" "$work/inet.log"; do
        if (( SECONDS >= deadline )); then echo "inet never refused the member at $host" >&2; exit 1; fi
        sleep .3
    done
done
node inet status --json | jq -e '.links_count == 0' >/dev/null
inet_key=$(node inet status --json | jq -er .self.key)
for n in "${nodes[@]}"; do
    if node "$n" peers --json | jq -e --arg k "$inet_key" 'any(.[]; .key == $k)' >/dev/null; then echo "$n linked with the rogue" >&2; exit 1; fi
done

# Keep a live ICMP stream across both transitions of the root rotation.
ip netns exec "$prefix-a1" ping -6 -n -i .3 "${addr[b1]}" > "$work/rotation.log" 2>&1 &
ping_pid=$!
pids+=("$ping_pid")
oldroot=$(jq -er '.sigs[0].key' "$work/admin/network.signed")
newroot=$("$bin" keygen --for-root --out "$work/admin/new.key" --json | jq -er .key)
admin root add "$newroot"
admin sign
publish a2
await_state active "$(serial)" "${nodes[@]}"
admin root remove "$oldroot"
admin sign --root-key-file "$work/admin/new.key"
publish b1
await_state active "$(serial)" "${nodes[@]}"
kill -INT "$ping_pid"
wait "$ping_pid"
grep -Eq ', 0(\.0+)?% packet loss' "$work/rotation.log"
unset 'pids[-1]'

admin remove-node --name b1 --root-key-file "$work/admin/new.key"
publish a1
revoked=$(serial)
await_state pending "$revoked" b1
await_state active "$revoked" pub1 a1 a2
if node pub1 net publish --local "$work/pub1/first.signed" >"$work/rollback.log" 2>&1; then
    echo "older manifest accepted" >&2
    exit 1
fi
# Prove rollback rejection by serial with a manifest signed by the current root.
cp "$work/a1/update.signed" "$work/pub1/before-add.signed"
admin add-node --name b1 --key "${pub[b1]}" --root-key-file "$work/admin/new.key"
publish pub1
await_state active "$(serial)" "${nodes[@]}"
if node pub1 net publish --local "$work/pub1/before-add.signed" >"$work/rollback.log" 2>&1; then
    echo "older serial accepted under current root" >&2
    exit 1
fi
ping_node b1 a1
