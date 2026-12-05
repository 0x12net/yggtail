#!/usr/bin/env bash
set -euo pipefail
bin=${1:?expected yggtail binary}
work=${2:?expected temporary directory}
here=$(cd "$(dirname "$0")" && pwd)
prefix="yt-discovery-$$"
nodes=(pub1 a1 a2 b1)
declare -A key addr pid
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
        if ((SECONDS>=deadline)); then echo "Timed out waiting for $1" >&2; return 1; fi
        sleep .2
    done
}
active(){ node "$1" status --json 2>/dev/null | jq -e '.state=="active" and .links_count>0' >/dev/null; }
ready(){ node "$1" nodes --json 2>/dev/null | jq -e 'length==4 and all(.[];.has_record)' >/dev/null; }
direct(){ node a1 peers --json | jq -e --arg key "${key[a2]}" 'any(.[];.key==$key and .up)' >/dev/null; }
mkdir "$work/admin"
admin init --id a1b2c3 --base-domain mesh.test
for n in "${nodes[@]}"; do
    mkdir -p "$work/$n"/{etc,lib,run}
    cp /etc/{group,passwd,nsswitch.conf} "$work/$n/etc/"
done
printf '%s\n' 'test fixture passphrase' > "$work/pass"
invite(){ admin invite --name "$1" --passphrase-file "$work/pass" --out "$work/$1/node.invite" >/dev/null; }
key[pub1]=$(node pub1 keygen --out "$work/pub1/key" --json | jq -er .key)
admin add-node --name pub1 --key "${key[pub1]}"
invite pub1
node pub1 join "$work/pub1/node.invite" --key "$work/pub1/key" --passphrase-file "$work/pass"
# Task 6.3: invites carry a bootstrap hint pinned to pub1, dialed pinned by joining nodes.
echo "{bootstrap:[\"tls://203.0.113.10:23235?key=${key[pub1]}\"]}" > "$work/admin/admin.hjson"
# First a node with an administrator-generated key, then locally generated keys.
admin add-node --name a1 --generate-key
invite a1
key[a1]=$(node a1 join "$work/a1/node.invite" --passphrase-file "$work/pass" --json | jq -er .key)
for n in a2 b1; do
    key[$n]=$(node "$n" keygen --out "$work/$n/key" --json | jq -er .key)
    admin add-node --name "$n" --key "${key[$n]}"
done
for n in a2 b1; do
    invite "$n"
    node "$n" join "$work/$n/node.invite" --key "$work/$n/key" --passphrase-file "$work/pass"
done
for n in "${nodes[@]}"; do
    # Disable multicast here to exercise endpoint-driven dialing in isolation.
    printf '%s\n' '{"firewall":"none","dns":{"enabled":false},"links":{"persistent":1,"direct_idle_timeout":"20s"},"multicast":{"enabled":false}}' > "$work/$n/etc/yggtail/a1b2c3/config.hjson"
    start "$n"
done
socket_ready(){ node pub1 status --json >/dev/null 2>&1; }
poll 10 socket_ready
# Task 6.20: a2 and b1 carry the newest manifest in their invites and push it
# to pub1 (pinned bootstrap) before linking, so no net publish is needed.
latest=$(admin verify --json | jq -er .serial)
current(){ node "$1" status --json 2>/dev/null | jq -e --argjson s "$latest" '.serial == $s' >/dev/null; }
poll 30 current pub1
for n in "${nodes[@]}"; do poll 90 active "$n"; done
for n in "${nodes[@]}"; do
    # Nodes join active with the manifest of their invite, so records can wait
    # for ironwood to converge and for the next digest round (50-70 s).
    poll 90 ready "$n"
    addr[$n]=$(node "$n" status --json | jq -er .self.address)
done
# Add an address to a live member. Once the member has signed its new
# record, all other nodes should see that address within ten seconds.
has_address(){
    python3 - "$work/$1/run/yggtail/a1b2c3.sock" "${key[b1]}" <<'PYTHON'
import json, socket, sys
with socket.socket(socket.AF_UNIX) as conn:
    conn.settimeout(1)
    conn.connect(sys.argv[1])
    conn.sendall(b'{"request":"getEndpoints"}\n')
    records=json.load(conn.makefile())['response']
sys.exit(0 if any(r['key']==sys.argv[2] and "quic://192.168.2.99:23235" in r['endpoints'] for r in records) else 1)
PYTHON
}
ip -n "$prefix-b1" addr add 192.168.2.99/24 dev lan
poll 35 has_address b1
all_updated(){ has_address pub1 && has_address a1 && has_address a2; }
poll 10 all_updated
# Confirm publication acknowledgement from the public neighbor using its signed endpoints.
admin sign
receipt=$(node a1 net publish --local "$work/admin/network.signed" --wait 2>&1)
if [[ $receipt == *"has not been confirmed"* ]]; then echo "$receipt" >&2; exit 1; fi
# Initially only pub1 is publicly reachable. Active application traffic should
# create a direct a1-a2 connection using the private LAN addresses.
ip netns exec "$prefix-a1" ping -6 -n -i .3 -w 24 "${addr[a2]}" >"$work/direct-ping.log" 2>&1 &
pid[traffic]=$!
poll 22 direct
wait "${pid[traffic]}"
unset 'pid[traffic]'
node a1 peers --json | jq -e --arg key "${key[a2]}" 'any(.[];.key==$key and (.remote_addr|startswith("192.168.1.")))' >/dev/null

# With only pub1 persistent, the private LAN transport closes after application
# traffic stops; the mesh continues to route through the public node.
idle(){ ! direct; }
poll 50 idle

stop
for n in "${nodes[@]}"; do
    file="$work/$n/lib/yggtail/a1b2c3/peers.cache"
    jq -e '(.records|length)>=3' "$file" >/dev/null
    # The pinned invite hint is kept verbatim in peers.cache (task 6.3).
    [[ $n == pub1 ]] || jq -e --arg u "tls://203.0.113.10:23235?key=${key[pub1]}" '.bootstrap|index($u)!=null' "$file" >/dev/null
    # Remove all bootstrap hints to prove restart depends on signed records.
    jq '.bootstrap=[]' "$file" > "$file.new"
    mv "$file.new" "$file"
done
for n in "${nodes[@]}"; do start "$n"; done
for n in "${nodes[@]}"; do poll 40 active "$n"; done
for n in a1 a2 b1; do
    ip netns exec "$prefix-$n" ping -6 -n -w 10 -c 1 "${addr[pub1]}" >/dev/null
done
