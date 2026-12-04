#!/usr/bin/env bash
source "$(dirname "$0")/nat_fixture.sh"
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
