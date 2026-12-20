#!/usr/bin/env bash
# D-17 (tasks 23.1, 23.2): a LAN host sends a Router Advertisement with a
# member's /64 and packets with a member's source. The node accepts nothing
# with a member's source from the LAN, sends nothing to a member's address
# into the LAN, and still reaches the member through tun. The mesh rule and
# table survive a crash, are replaced at start and removed on shutdown.
set -euo pipefail
bin=${1:?expected yggtail binary}
work=${2:?expected temporary directory}
here=$(cd "$(dirname "$0")" && pwd)
prefix="yt-pin-$$"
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
active(){ status "$1" | jq -e '.state=="active" and .acl=="nftables" and (.tun_error // "") == ""' >/dev/null; }
reaches(){ ip netns exec "$prefix-$1" ping -6 -c1 -W2 "$2" >/dev/null 2>&1; }
# counter <namespace> prints the packet count of the probe table's rule.
counter(){ ip netns exec "$prefix-$1" nft -j list table inet probe | jq -er '[.nftables[].rule? // empty | .expr[] | .counter? // empty | .packets] | add'; }

printf '%s\n' 'test fixture passphrase' > "$work/pass"
mkdir "$work/admin"
admin init --id a1b2c3 --base-domain mesh.test
for n in "${nodes[@]}"; do
    mkdir -p "$work/$n"/{etc,lib,run}
    cp /etc/{group,passwd,nsswitch.conf} "$work/$n/etc/"
done
admin add-node --name pub1 --generate-key --address 203.0.113.10
admin add-node --name a1 --generate-key
jq -r '.payload | @base64d' "$work/admin/network.signed" |
    jq '.acl=[{from:["*"],to:["*"],ports:["icmp"]}]' > "$work/admin/network.hjson"
admin sign
for n in "${nodes[@]}"; do
    admin invite --name "$n" --passphrase-file "$work/pass" --out "$work/$n/node.invite" >/dev/null
    node "$n" join "$work/$n/node.invite" --passphrase-file "$work/pass" >/dev/null
    printf '%s\n' '{"firewall":"nftables","dns":{"enabled":false},"multicast":{"enabled":false}}' > "$work/$n/etc/yggtail/a1b2c3/config.hjson"
done

# a1 and a2 share natA's LAN; a2 is not a member. a1 takes Router
# Advertisements even with forwarding on, as a misconfigured host would.
ip -n "$prefix-a1" addr add fd00:1::10/64 dev lan nodad
ip -n "$prefix-a2" addr add fd00:1::20/64 dev lan nodad
ip netns exec "$prefix-a1" sysctl -qw net.ipv6.conf.lan.accept_ra=2 net.ipv6.conf.lan.accept_ra_pinfo=1 net.ipv6.conf.lan.autoconf=1
for n in "${nodes[@]}"; do start "$n"; done
poll 60 active pub1
poll 60 active a1
member=$(address pub1)
mesh=$(python3 -c 'import ipaddress,sys; print(ipaddress.ip_network(sys.argv[1]+"/32",strict=False))' "$member")
member64=$(python3 -c 'import ipaddress,sys; print(ipaddress.ip_network(sys.argv[1]+"/64",strict=False))' "$member")
poll 60 reaches a1 "$member"

# a1 counts LAN packets with a mesh source that pass its filter (priority 10
# runs after the node's table); a2 counts packets to a mesh address that a1
# sends into the LAN.
ip netns exec "$prefix-a1" nft -f - <<NFT
table inet probe {
 chain input { type filter hook input priority 10; policy accept; iifname "lan" ip6 saddr $mesh counter; }
}
NFT
ip netns exec "$prefix-a2" nft -f - <<NFT
table inet probe {
 chain input { type filter hook prerouting priority -300; policy accept; iifname "lan" ip6 daddr $mesh counter; }
}
NFT
# a2 speaks as the member: the member's address on its LAN interface.
ip -n "$prefix-a2" addr add "$member/128" dev lan nodad
spoof(){ ip netns exec "$prefix-a2" ping -6 -c2 -W1 -I "$member" fd00:1::10 >/dev/null 2>&1 && { echo "a1 answered a member source from the LAN" >&2; exit 1; } || true; }
spoof
[[ $(counter a1) == 0 ]] || { echo "a1 accepted a member source from the LAN" >&2; exit 1; }

# a2 advertises the member's /64 as on-link and autonomous.
ip netns exec "$prefix-a2" python3 - "$member64" <<'PY'
import ipaddress, socket, struct, sys
net = ipaddress.ip_network(sys.argv[1])
ifindex = socket.if_nametoindex("lan")
ra = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, 0, 0, 0)
pio = struct.pack("!BBBBIII", 3, 4, 64, 0xC0, 3600, 3600, 0) + net.network_address.packed
s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, ifindex)
for _ in range(3):
    s.sendto(ra + pio, ("ff02::1", 0, 0, ifindex))
PY
ra_route(){ [[ -n $(ip -n "$prefix-a1" -6 route show "$member64" dev lan) ]]; }
poll 10 ra_route
spoof
[[ $(counter a1) == 0 ]] || { echo "a1 accepted a member source from the LAN after the RA" >&2; exit 1; }
# The instance table behind its rule still takes mesh traffic to tun.
ip -n "$prefix-a1" -6 route get "$member" | grep -q 'dev yggtail-a1b2c3' || { ip -n "$prefix-a1" -6 route get "$member" >&2; echo "the RA moved the member route off tun" >&2; exit 1; }
poll 10 reaches a1 "$member"
[[ $(counter a2) == 0 ]] || { echo "a1 sent traffic for a member into the LAN" >&2; exit 1; }
warned(){ grep -q "Routes inside the network prefix" "$work/a1.log"; }
poll 15 warned
echo "member prefix pinned: no member source accepted from the LAN, nothing sent to a member through it, the member still reached through tun."

# Rule and table are restored after another program deletes them, survive a
# crash, are replaced at the next start and removed on shutdown. The RA
# route would refuse the start (checkRoute).
table=$((0x79a1b2c3))
rules(){ ip -n "$prefix-a1" -6 rule show to "$mesh" | grep -c "lookup $table" || true; }
table_routes(){ ip -n "$prefix-a1" -6 route show table "$table" | wc -l; }
ip netns exec "$prefix-a1" sysctl -qw net.ipv6.conf.lan.accept_ra=0
ip -n "$prefix-a1" -6 route del "$member64" dev lan
for a in $(ip -n "$prefix-a1" -j -6 addr show dev lan | jq -r '.[].addr_info[] | select(.dynamic) | .local'); do
    ip -n "$prefix-a1" -6 addr del "$a/64" dev lan
done
# Another program (systemd-networkd) deletes the rule and the tun route: the
# node puts them back within its 10 s check.
ip -n "$prefix-a1" -6 rule del to "$mesh" lookup "$table"
ip -n "$prefix-a1" -6 route del "$mesh" dev yggtail-a1b2c3 table "$table"
[[ $(rules) == 0 ]]
one_rule(){ [[ $(rules) == 1 ]] && ip -n "$prefix-a1" -6 route show table "$table" | grep -q "dev yggtail-a1b2c3"; }
poll 15 one_rule
grep -q "Restored the mesh rule" "$work/a1.log" || { echo "rule restore not logged" >&2; exit 1; }
poll 10 reaches a1 "$member"
kill -9 "${pid[a1]}"; wait "${pid[a1]}" || true; unset 'pid[a1]'
[[ $(rules) == 1 ]] || { echo "rule gone after a crash" >&2; exit 1; }
start a1
poll 60 active a1
[[ $(rules) == 1 ]] || { ip -n "$prefix-a1" -6 rule >&2; echo "rule not replaced after a crash" >&2; exit 1; }
poll 30 reaches a1 "$member"
stop
[[ $(rules) == 0 && $(table_routes) == 0 ]] || { ip -n "$prefix-a1" -6 rule >&2; ip -n "$prefix-a1" -6 route show table "$table" >&2; echo "rule or table left after shutdown" >&2; exit 1; }
echo "mesh rule replaced after a crash and removed on shutdown."
