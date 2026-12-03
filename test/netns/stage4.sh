#!/usr/bin/env bash
set -euo pipefail
bin=${1:?expected yggtail binary}
work=${2:?expected temporary directory}
mode=${3:?expected NAT mode}
here=$(cd "$(dirname "$0")" && pwd)
prefix="yt-nat-$$"
nodes=(pub1 inet a1 b1)
pids=()
declare -A key addr
cleanup(){
    local code=$?
    for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
    for p in "${pids[@]}"; do wait "$p" 2>/dev/null || true; done
    if ((code)); then tail -n 50 "$work"/*.log >&2 || true; fi
    "$here/topology.sh" down "$prefix"
}
"$here/topology.sh" up "$prefix" "$mode"
trap cleanup EXIT
ip -n "$prefix-inet" addr add 203.0.113.11/24 dev br0
# Each router drops incoming connections without an existing mapping. Only
# outbound LAN traffic and replies to its established flows may be forwarded.
for router in natA natB; do
    remote=203.0.113.21
    [[ $router == natA ]] && remote=203.0.113.22
    ip netns exec "$prefix-$router" nft -f - <<NFT
table ip filter {
 set punched { type ipv4_addr; flags dynamic, timeout; timeout 30s; }
 counter probes {}
 # Unmatched packets addressed to the router must not create a local-input
 # conntrack tuple which would force a different source port on the LAN flow.
 chain input { type filter hook input priority filter; policy accept; iifname "wan" meta l4proto udp drop; }
 chain forward {
  type filter hook forward priority filter; policy drop;
  # Force initial direct dials to fail, so the fallback must use punch packets.
  iifname "br0" ip daddr $remote meta l4proto udp @th,64,40 0x0059545031 update @punched { ip daddr } counter name probes accept
  iifname "br0" ip daddr @punched accept
  iifname "br0" ip daddr $remote meta l4proto udp drop
  iifname "br0" oifname "wan" accept
  ct state established,related accept
 }
}
NFT
done
node(){ local n=$1;shift; ip netns exec "$prefix-$n" "$here/node-exec.sh" "$work/$n" "$bin" "$@"; }
admin(){ "$bin" net "$@" --dir "$work/admin"; }
poll(){
    local timeout=$1;shift
    local end=$((SECONDS+timeout))
    until "$@"; do
        if ((SECONDS>=end)); then echo "Timed out waiting for $*" >&2; return 1; fi
        sleep .3
    done
}
nat_is(){
    if [[ $1 == a1 || $1 == b1 ]]; then observer_links "$1" || return 1; fi
    node "$1" status --json 2>/dev/null | jq -e --arg t "$2" '.state=="active" and .nat==$t' >/dev/null
}
direct(){ node a1 peers --json | jq -e --arg k "${key[b1]}" 'any(.[];.up and .key==$k and (.uri|startswith("quic://")))' >/dev/null; }
mkdir "$work/admin"
admin init --id 3c --base-domain mesh.test
for n in "${nodes[@]}"; do
    mkdir -p "$work/$n"/{etc,lib,run}
    cp /etc/{group,passwd,nsswitch.conf} "$work/$n/etc/"
    key[$n]=$(node "$n" keygen --out "$work/$n/key" --json | jq -er .key)
    admin add-node --name "$n" --key "${key[$n]}"
done
for n in "${nodes[@]}"; do
    node "$n" join --manifest "$work/admin/network.signed" --key "$work/$n/key" --no-start
    # Advertise public nodes explicitly: br0 is a test bridge and normal
    # interface discovery may exclude it.
    advertise='[]'; hints=(--bootstrap quic://203.0.113.10:23100 --bootstrap quic://203.0.113.11:23100)
    case $n in
        pub1) advertise='["quic://203.0.113.10:23100"]'; hints=(--bootstrap quic://203.0.113.11:23100);;
        inet) advertise='["quic://203.0.113.11:23100"]'; hints=(--bootstrap quic://203.0.113.10:23100);;
    esac
    jq -n --argjson ad "$advertise" '{firewall:"none",listen:["quic://[::]:23100"],advertise:$ad,dns:{enabled:false},multicast:{enabled:false},links:{persistent:2},nat:{upnp:false,hole_punching:true},log_level:"debug"}' > "$work/$n/etc/yggtail/3c/config.hjson"
    ip netns exec "$prefix-$n" "$here/node-exec.sh" "$work/$n" "$bin" run --id 3c "${hints[@]}" >"$work/$n.log" 2>&1 &
    pids+=("$!")
done
# NAT classification requires two independent observer destinations. Pin those
# fixture links using the upstream admin operation so bootstrap's first winner
# cannot collapse this two-observer experiment into a one-observer mesh.
observer_links(){
    python3 - "$work/$1/run/yggtail/3c.sock" <<'PYTHON'
import json, socket, sys
def call(method,args):
    with socket.socket(socket.AF_UNIX) as c:
        c.settimeout(2)
        c.connect(sys.argv[1])
        c.sendall(json.dumps({"request":method,"arguments":args}).encode()+b'\n')
        return json.load(c.makefile())
try:
    peers=call('getLinks',{})['response']
    for host in ('203.0.113.10','203.0.113.11'):
        if not any(p['up'] and p['remote_addr']==host+':23100' for p in peers):
            call('addPeer',{'uri':'quic://'+host+':23100'})
            sys.exit(1)
except (OSError,KeyError):
    sys.exit(1)
PYTHON
}
for n in a1 b1; do poll 45 observer_links "$n"; done
type=cone
if [[ $mode == random ]];then type=symmetric;fi
for n in a1 b1; do
    poll 100 nat_is "$n" "$type"
    addr[$n]=$(node "$n" status --json | jq -er .self.address)
done
poll 30 nat_is pub1 none
# Continuous traffic activates the on-demand manager. In the random mapping
# case it must continue to traverse the public nodes for the entire interval.
ip netns exec "$prefix-a1" ping -6 -n -i 1 -w 80 "${addr[b1]}" >"$work/peer-ping.log" 2>&1 &
pids+=("$!")
if [[ $type == cone ]];then
    poll 70 direct
    for router in natA natB; do
        ip netns exec "$prefix-$router" nft -j list counter ip filter probes | jq -e '[.nftables[].counter? | select(.packets>0)] | length>0' >/dev/null
    done
else
    for _ in {1..20}; do
        if direct; then echo "unexpected direct link behind symmetric NATs" >&2;exit 1;fi
        sleep 1
    done
fi
ip netns exec "$prefix-a1" ping -6 -n -W 2 -c 2 "${addr[b1]}" >/dev/null
