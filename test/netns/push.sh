#!/usr/bin/env bash
# Tasks 6.20 and 6.21: nodes join without net publish by pushing the manifest
# from their invite, and the admin publishes from the bench host, which is not
# a node. No file is copied to a node.
set -euo pipefail
bin=${1:?expected yggtail binary}
work=${2:?expected temporary directory}
here=$(cd "$(dirname "$0")" && pwd)
prefix="yt-push-$$"
nodes=(pub1 a1 a2 b1)
declare -A key pid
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
# The bench host reaches pub1 at 203.0.113.10 through the inet bridge; inet runs no node.
ip -n "$prefix-inet" addr add 203.0.113.2/24 dev br0
node(){ local n=$1; shift; ip netns exec "$prefix-$n" "$here/node-exec.sh" "$work/$n" "$bin" "$@"; }
admin(){ "$bin" net "$@" --dir "$work/admin"; }
publish_from_host(){ ip netns exec "$prefix-inet" "$bin" net publish --dir "$work/admin" "$@"; }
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
        sleep .2
    done
}
serial(){ admin verify --json | jq -er .serial; }
has_serial(){ node "$1" status --json 2>/dev/null | jq -e --argjson s "$2" '.serial==$s' >/dev/null; }
all_have(){ local s=$1 n; shift; for n in "$@"; do has_serial "$n" "$s" || return 1; done; }
linked(){ node "$1" peers --json 2>/dev/null | jq -e --arg k "${key[$2]}" 'any(.[];.key==$k and .up)' >/dev/null; }
unlinked(){ node "$1" status --json 2>/dev/null | jq -e '.links_count==0' >/dev/null; }
removed(){ node "$1" status --json 2>/dev/null | jq -e '.state=="pending" and .links_count==0' >/dev/null; }
pushes(){ grep -c "Accepted pushed manifest" "$work/pub1.log" || true; }
printf '%s\n' 'test fixture passphrase' > "$work/pass"
# join_node <node> [net invite options]: add, invite and join a node with an
# admin-generated key, then start it; nothing is published.
join_node(){
    local n=$1; shift
    admin add-node --name "$n" --generate-key
    admin invite --name "$n" --passphrase-file "$work/pass" --out "$work/$n/node.invite" "$@" >/dev/null
    key[$n]=$(node "$n" join "$work/$n/node.invite" --passphrase-file "$work/pass" --json | jq -er .key)
    # Without multicast, links come only from the invite and endpoint records.
    printf '%s\n' '{"firewall":"none","dns":{"enabled":false},"multicast":{"enabled":false}}' > "$work/$n/etc/yggtail/a1b2c3/config.hjson"
    start "$n"
}
mkdir "$work/admin"
admin init --id a1b2c3 --base-domain mesh.test
for n in "${nodes[@]}"; do
    mkdir -p "$work/$n"/{etc,lib,run}
    cp /etc/{group,passwd,nsswitch.conf} "$work/$n/etc/"
done
# pub1 is reachable: admin.hjson pins its quic and tls addresses for the other invites.
admin add-node --name pub1 --generate-key --address 203.0.113.10
admin invite --name pub1 --passphrase-file "$work/pass" --out "$work/pub1/node.invite" >/dev/null
key[pub1]=$(node pub1 join "$work/pub1/node.invite" --passphrase-file "$work/pass" --json | jq -er .key)
printf '%s\n' '{"firewall":"none","dns":{"enabled":false},"multicast":{"enabled":false}}' > "$work/pub1/etc/yggtail/a1b2c3/config.hjson"
start pub1
poll 30 has_serial pub1 "$(serial)"

# Task 6.20: a joining node pushes the manifest from its invite to pub1 and links within 10 s.
join_node a1
poll 10 linked a1 pub1
poll 90 all_have "$(serial)" pub1 a1
sleep 10 # a1 and a2 share natA's address; pub1 takes one push per address per 10 s
join_node a2
poll 10 linked a2 pub1
poll 90 all_have "$(serial)" pub1 a1 a2
echo "a1 and a2 joined without net publish."

# An invite with only an unpinned address gives no push: pub1 never learns b1.
before=$(pushes)
known=$(serial)
join_node b1 --bootstrap tls://203.0.113.10:23235
sleep 15
[[ $(pushes) == "$before" ]] || { echo "a node with an unpinned-only invite pushed its manifest" >&2; exit 1; }
has_serial pub1 "$known" || { echo "pub1 accepted b1's manifest without a push" >&2; exit 1; }
unlinked b1

# Task 6.21: the bench host publishes over the push protocol; b1 becomes a member.
# pub1 is pinned twice (quic and tls); one push per source address gets through.
publish_from_host
poll 90 all_have "$(serial)" pub1 a1 a2 b1
poll 30 linked b1 pub1
# A removal published from the bench host disconnects the removed node.
admin remove-node --name a2
sleep 10 # members take one push per source address per 10 s
publish_from_host
poll 90 removed a2
poll 90 all_have "$(serial)" pub1 a1 b1
echo "Publishing from the bench host added b1 and removed a2."

# Publishing through a node's admin socket still waits for propagation.
admin sign
receipt=$(node a1 net publish --local "$work/admin/network.signed" --wait 2>&1)
if [[ $receipt == *"has not been confirmed"* ]]; then echo "$receipt" >&2; exit 1; fi
poll 90 all_have "$(serial)" pub1 a1 b1
