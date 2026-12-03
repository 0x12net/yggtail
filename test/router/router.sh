#!/bin/bash
set -euo pipefail
mode=$1
for ns in natA client ext; do ip netns add "$ns"; ip -n "$ns" link set lo up; done
ip -n natA link add lan type veth peer eth0 netns client
ip -n natA link add wan type veth peer eth0 netns ext
ip -n client address add 192.168.1.10/24 dev eth0
ip -n natA address add 192.168.1.1/24 dev lan
# Simulated Internet segment exists only in this container.
ip -n natA address add 93.184.216.34/24 dev wan
ip -n ext address add 93.184.216.1/24 dev eth0
for i in lan wan; do ip -n natA link set "$i" up; done
ip -n client link set eth0 up
ip -n ext link set eth0 up
ip -n natA route add default via 93.184.216.1
ip -n client route add default via 192.168.1.1
ip netns exec natA sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
ip netns exec natA nft -f - <<'NFT'
table inet mini {
 chain prerouting_miniupnpd { type nat hook prerouting priority dstnat; policy accept; }
 chain postrouting_miniupnpd { type nat hook postrouting priority srcnat; policy accept; }
 chain miniupnpd { type filter hook forward priority filter; policy accept; }
}
NFT
upnp=yes
pmp=no
if [[ $mode == pmp ]]; then upnp=no; pmp=yes; fi
cat >/tmp/igd.conf <<CONFIG
upnp_table_name=mini
upnp_nat_table_name=mini
ext_ifname=wan
ext_ip=93.184.216.34
listening_ip=lan
enable_upnp=$upnp
enable_natpmp=$pmp
secure_mode=yes
port=5000
lease_file=/tmp/leases
allow 1024-65535 192.168.1.0/24 1024-65535
deny 0-65535 0.0.0.0/0 0-65535
CONFIG
ip netns exec natA miniupnpd -d -4 -f /tmp/igd.conf >/tmp/igd.log 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT
sleep 1
if ! ip netns exec client env YGGTAIL_MAPPING_BENCH=client /bench -test.v -test.run TestMiniUPnPd -test.timeout=20s; then cat /tmp/igd.log; exit 1; fi
