#!/usr/bin/env bash
# Reuse the four-node cone NAT bench. The fourth argument is the netns test binary.
source "$(dirname "$0")/nat_fixture.sh"
export YGGTAIL_FLOW_TARGET="${addr[b1]}" YGGTAIL_FLOW_WORK="$work"
YGGTAIL_FLOW_ROLE=server ip netns exec "$prefix-b1" "$4" -test.run '^TestFailoverSessions$' >"$work/flow-server.log" 2>&1 &
pids+=("$!")
poll 10 test -s "$work/flow-host.pub"
YGGTAIL_FLOW_ROLE=client ip netns exec "$prefix-a1" "$4" -test.run '^TestFailoverSessions$' >"$work/flow-client.log" 2>&1 &
client=$!
pids+=("$client")
python3 "$here/failover.py" "$prefix" "$work"
touch "$work/flow.stop"
poll 10 test ! -d "/proc/$client"
wait "$client"
