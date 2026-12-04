#!/usr/bin/env bash
# Reuse the four-node cone NAT bench. The fourth argument is the netns test binary.
# By default the trace is passive. Set YGGTAIL_FAILOVER_PASSIVE=0 for independent
# 10 Hz UDP probes in both directions in addition to the original TCP sessions.
# Keep the initial punch gate open during measurement. Only explicit faults
# should interrupt the path while an application is using it.
YGGTAIL_PUNCH_WINDOW=10m
source "$(dirname "$0")/nat_fixture.sh"
for n in a1 b1; do
    remote=a1
    [[ $n == a1 ]] && remote=b1
    ip netns exec "$prefix-$n" python3 "$here/failover_probe.py" "${addr[$n]}" "${addr[$remote]}" "$work" "$n" >"$work/$n-probe.log" 2>&1 &
    pids+=("$!")
done
export YGGTAIL_FLOW_TARGET="${addr[b1]}" YGGTAIL_FLOW_WORK="$work"
YGGTAIL_FLOW_ROLE=server ip netns exec "$prefix-b1" "$4" -test.run '^TestFailoverSessions$' >"$work/flow-server.log" 2>&1 &
pids+=("$!")
poll 10 test -s "$work/flow-host.pub"
YGGTAIL_FLOW_ROLE=client ip netns exec "$prefix-a1" "$4" -test.run '^TestFailoverSessions$' >"$work/flow-client.log" 2>&1 &
client=$!
pids+=("$client")
python3 -B "$here/${5:-failover.py}" "$prefix" "$work"
touch "$work/flow.stop"
poll 10 test ! -d "/proc/$client"
wait "$client"
