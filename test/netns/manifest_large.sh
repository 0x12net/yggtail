#!/usr/bin/env bash
# Grow the signed envelope to the full transport limit: the payload padded
# with whitespace inside the signature, plus seven untrusted signatures. The
# actual bytes must survive invite/join, push and gossip.
set -euo pipefail
bin=${1:?expected yggtail binary}
work=${2:?expected temporary directory}
limit=${3:?expected envelope size limit}
testbin=${4:?expected the bench test binary}
here=$(cd "$(dirname "$0")" && pwd)
prefix="yt-large-$$"
nodes=(pub1 a1 b1)
declare -A key pid
cleanup(){
    local code=$?
    for p in "${pid[@]}"; do kill "$p" 2>/dev/null || true; done
    for p in "${pid[@]}"; do wait "$p" || true; done
    if ((code)); then tail -n 35 "$work"/*.log >&2 || true; fi
    "$here/topology.sh" down "$prefix"
}
"$here/topology.sh" up "$prefix" persistent
trap cleanup EXIT
ip -n "$prefix-inet" addr add 203.0.113.2/24 dev br0
node(){ local n=$1; shift; ip netns exec "$prefix-$n" "$here/node-exec.sh" "$work/$n" "$bin" "$@"; }
admin(){ "$bin" net "$@" --dir "$work/admin"; }
publish_from_host(){
    ip netns exec "$prefix-inet" "$bin" net publish --dir "$work/admin" --to "tls://203.0.113.10:23235?key=${key[pub1]}"
}
start(){
    local n=$1
    ip netns exec "$prefix-$n" "$here/node-exec.sh" "$work/$n" "$bin" run --id a1b2c3 >"$work/$n.log" 2>&1 &
    pid[$n]=$!
}
poll(){
    local duration=$1; shift
    local deadline=$((SECONDS+duration))
    until "$@"; do
        if ((SECONDS>=deadline)); then
            echo "Timed out waiting for $*" >&2
            return 1
        fi
        sleep .1
    done
}
statefile(){ echo "$work/$1/lib/yggtail/a1b2c3/trust.json"; }
same_envelope(){ jq -er .manifest "$(statefile "$1")" 2>/dev/null | base64 -d | cmp -s "$work/admin/network.signed" -; }
removed(){ node "$1" status --json 2>/dev/null | jq -e '.state=="pending" and .links_count==0' >/dev/null; }
active(){
    node "$1" status --json 2>/dev/null | jq -e '.state=="active" and .links_count>0' >/dev/null
}
current(){
    local n=$1 serial=$2
    node "$n" status --json 2>/dev/null | jq -e --argjson s "$serial" '.serial==$s' >/dev/null && same_envelope "$n"
}
all_current(){
    local serial=$1 n
    for n in "${nodes[@]}"; do current "$n" "$serial" || return 1; done
}
pad_envelope(){
    YGGTAIL_PAD_ENVELOPE="$work/admin/network.signed" YGGTAIL_PAD_ROOT_KEY="$work/admin/root.key" \
        "$testbin" -test.run '^TestLargeManifestTransfer$' >/dev/null
    (($(stat -c %s "$work/admin/network.signed") == limit))
}
serial(){ admin verify --json | jq -er .serial; }
ping_replies(){ grep -c 'bytes from' "$work/ping.log" || true; }
mkdir "$work/admin"
admin init --id a1b2c3 --base-domain mesh.test
admin add-node --name pub1 --generate-key --address 203.0.113.10
for n in a1 b1; do admin add-node --name "$n" --generate-key; done
pad_envelope
latest=$(serial)
printf '%s\n' 'test fixture passphrase' > "$work/pass"
chmod 600 "$work/pass"
for n in "${nodes[@]}"; do
    mkdir -p "$work/$n"/{etc,lib,run}
    cp /etc/{group,passwd,nsswitch.conf} "$work/$n/etc/"
    admin invite --name "$n" --passphrase-file "$work/pass" --out "$work/$n/node.invite" >/dev/null
    key[$n]=$(node "$n" join "$work/$n/node.invite" --passphrase-file "$work/pass" --json | jq -er .key)
    same_envelope "$n"
    printf '%s\n' '{"firewall":"none","dns":{"enabled":false},"multicast":{"enabled":false},"nat":{"hole_punching":false},"links":{"persistent":1}}' > "$work/$n/etc/yggtail/a1b2c3/config.hjson"
    start "$n"
done
for n in "${nodes[@]}"; do poll 30 active "$n"; done
poll 10 all_current "$latest"
echo "Invite and join retained all $limit envelope bytes."

# Shape the receiver's ingress. Probe application traffic independently of
# gossip so that both kinds of traffic share the slow path.
ip netns exec "$prefix-natB" tc qdisc replace dev to-b1 root netem delay 30ms rate 512kbit
public_address=$(node pub1 status --json | jq -er .self.address)
ip netns exec "$prefix-b1" ping -6 -n -i .2 -s 256 -w 25 "$public_address" >"$work/ping.log" 2>&1 &
pid[traffic]=$!
poll 10 grep -q 'bytes from' "$work/ping.log"
before=$(ping_replies)
admin sign
pad_envelope
latest=$(serial)
publish_from_host
poll 20 all_current "$latest"
after=$(ping_replies)
((after > before))
echo "Push to pub1 and gossip to both neighbors retained all $limit bytes on the slow link, with $((after-before)) concurrent ping responses."

# The removed node must acquire the full removal envelope during its 10s
# grace; reaching pending and disconnecting alone would not prove delivery.
sleep 10
admin remove-node --name b1
pad_envelope
latest=$(serial)
deadline=$((SECONDS+10))
publish_from_host
remaining=$((deadline-SECONDS))
((remaining>0))
poll "$remaining" current b1 "$latest"
poll 10 all_current "$latest"
poll 15 removed b1
echo "Removed node acquired all $limit bytes before the grace period elapsed."
