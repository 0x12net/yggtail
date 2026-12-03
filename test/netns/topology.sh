#!/usr/bin/env bash
set -Eeuo pipefail

action=${1:?expected up or down}
prefix=${2:?expected bench identifier}
[[ $prefix =~ ^yt-[a-zA-Z0-9-]+$ ]] || exit 2
nodes=(inet pub1 natA natB a1 a2 b1)

if [[ $action == down ]]; then
    for node in "${nodes[@]}"; do
        if [[ -e /run/netns/$prefix-$node ]]; then
            ip netns delete "$prefix-$node"
        fi
    done
    exit 0
fi

[[ $action == up ]] || exit 2
mode=${3:?expected persistent or random}
[[ $mode == persistent || $mode == random ]] || exit 2

# Roll back only namespaces created by this invocation on setup failure.
created=()
rollback() {
    for node in "${created[@]}"; do ip netns delete "$prefix-$node"; done
}
trap rollback ERR
for node in "${nodes[@]}"; do
    ip netns add "$prefix-$node"
    created+=("$node")
    ip -n "$prefix-$node" link set lo up
done

link() {
    local left=$1 left_if=$2 right=$3 right_if=$4
    ip -n "$prefix-$left" link add "$left_if" type veth peer name "$right_if" netns "$prefix-$right"
    ip -n "$prefix-$left" link set "$left_if" up
    ip -n "$prefix-$right" link set "$right_if" up
}

bridge() {
    ip -n "$prefix-$1" link add br0 type bridge
    ip -n "$prefix-$1" link set br0 up
}

bridge inet
for node in pub1 natA natB; do
    link inet "to-$node" "$node" wan
    ip -n "$prefix-inet" link set "to-$node" master br0
done
ip -n "$prefix-pub1" addr add 203.0.113.10/24 dev wan

lan() {
    local router=$1 subnet=$2
    shift 2
    local address=10
    ip -n "$prefix-$router" addr add "203.0.113.$((subnet + 20))/24" dev wan
    bridge "$router"
    ip -n "$prefix-$router" addr add "192.168.$subnet.1/24" dev br0
    for node in "$@"; do
        link "$router" "to-$node" "$node" lan
        ip -n "$prefix-$router" link set "to-$node" master br0
        ip -n "$prefix-$node" addr add "192.168.$subnet.$address/24" dev lan
        ip -n "$prefix-$node" route add default via "192.168.$subnet.1"
        ((address+=1))
    done
    ip netns exec "$prefix-$router" sysctl -qw net.ipv4.ip_forward=1
    ip netns exec "$prefix-$router" nft -f - <<NFT
table ip nat {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "wan" ip saddr 192.168.$subnet.0/24 masquerade $mode
    }
}
NFT
}

lan natA 1 a1 a2
lan natB 2 b1
