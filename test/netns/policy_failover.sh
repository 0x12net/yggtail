#!/usr/bin/env bash
# Keep the random NAT fixture's four QUIC nodes and enable policy on each.
configure_nat_node() {
    local config=$2
    jq '.firewall="nftables" | .dns={enabled:true,systemd_resolved:"off"}' "$config" > "$config.tmp"
    mv "$config.tmp" "$config"
}
source "$(dirname "$0")/nat_fixture.sh"

for n in a1 b1; do
    printf 'nameserver %s\n' "${addr[$n]}" > "$work/$n/etc/resolv.conf"
done

dns_matches() {
    local n=$1 target=$2 answer
    answer=$(ip netns exec "$prefix-$n" "$here/node-exec.sh" "$work/$n" dig +short +time=2 +tries=1 "$target.mesh.test" AAAA) || return 1
    [[ $answer == "${addr[$target]}" ]]
}
has_revision() {
    node "$1" status --json | jq -e --argjson s "$2" '.state=="active" and .serial==$s' >/dev/null
}
mesh_ping() {
    ip netns exec "$prefix-a1" ping -6 -n -c 1 -W 1 "${addr[b1]}" >/dev/null
}
only_relay_path() {
    if direct; then echo 'Unexpected direct leaf-to-leaf link' >&2; return 1; fi
    poll 90 mesh_ping
    dns_matches a1 b1
    dns_matches b1 a1
}

# An actual WAN cut disconnects pub1 from both NATs and the other relay.
ip -n "$prefix-pub1" link set wan down
only_relay_path
for n in a1 b1; do
    ip netns exec "$prefix-$n" nft list table inet yggtail_a1b2c3 >/dev/null
done
echo "Both leaves reported symmetric NAT; DNS and ICMP work with pub1 disconnected."

ip netns exec "$prefix-b1" python3 -u "$here/policy_failover_probe.py" server "${addr[b1]}" > "$work/echo.log" 2>&1 &
pids+=("$!")
poll 5 grep -qx ready "$work/echo.log"
coproc SESSION { exec ip netns exec "$prefix-a1" "$here/node-exec.sh" "$work/a1" python3 -u "$here/policy_failover_probe.py" client b1.mesh.test; }
pids+=("$SESSION_PID")
probe() {
    local response
    printf '%s\n' "$1" >&"${SESSION[1]}"
    IFS= read -r -t 36 response <&"${SESSION[0]}"
    [[ $response == "OK $1" ]] || { echo "Probe $1 returned $response" >&2; return 1; }
}
probe baseline

# Keep a positive-control TCP flow and ICMP while revoking the other flow.
jq -r '.payload | @base64d' "$work/admin/network.signed" |
    jq '.acl=[{from:["a1"],to:["b1"],ports:["tcp/22102","icmp"]}]' > "$work/admin/network.hjson"
admin sign
serial=$(admin verify --json | jq -er .serial)
node inet net publish "$work/admin/network.signed"
for n in inet a1 b1; do poll 45 has_revision "$n" "$serial"; done
probe revoked
echo "Updated ACL at serial $serial blocked the established flow and a new connection; control flow remained usable."

ip -n "$prefix-pub1" link set wan up
for n in a1 b1; do poll 90 observer_links "$n"; done
poll 90 has_revision pub1 "$serial"
probe returned

# Isolate inet's daemon at its public address. Its L2 bridge still carries
# frames to pub1, now the only possible relay between the two leaves.
ip netns exec "$prefix-inet" nft -f - <<'NFT'
table ip relay_cut {
    chain input { type filter hook input priority -10; policy accept; ip daddr 203.0.113.11 udp dport 23235 drop; }
    chain output { type filter hook output priority -10; policy accept; ip saddr 203.0.113.11 meta l4proto udp drop; }
}
NFT
only_relay_path
probe switched
# A missing reply alone would also be consistent with one-way filtering.
if grep -Eq '^22101 (revoked|returned|switched)' "$work/echo.log"; then
    echo 'Revoked application data reached the server' >&2
    exit 1
fi
echo "Restored relay accepted serial $serial; DNS, ICMP and the control flow work through it, and both denied checks still hold."
