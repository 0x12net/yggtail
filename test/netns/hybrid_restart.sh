#!/usr/bin/env bash
# Continuous one-way UDP through public relays while the receiver daemon restarts.
configure_nat_node() {
    local config=$2
    jq '.nat.hole_punching=false' "$config" > "$config.tmp"
    mv "$config.tmp" "$config"
}
source "$(dirname "$0")/nat_fixture.sh"
sender="${addr[a1]}"
receiver="${addr[b1]}"
if direct; then
    echo "direct path unexpectedly available" >&2
    exit 1
fi
ip netns exec "$prefix-b1" python3 -u - "$work" <<'PYTHON' > "$work/udp-recv.log" 2>&1 &
import socket, sys, time
from pathlib import Path
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.bind(("::", 45001))
work = Path(sys.argv[1])
(work / "udp.ready").touch()
while True:
    data, _ = s.recvfrom(4096)
    (work / "udp.received").write_text(str(time.monotonic()))
PYTHON
pids+=("$!")
poll 10 test -e "$work/udp.ready"
ip netns exec "$prefix-a1" python3 -u - "$sender" "$receiver" <<'PYTHON' > "$work/udp-send.log" 2>&1 &
import socket, sys, time
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.bind((sys.argv[1], 0))
while True:
    try:
        s.sendto(b"one-way test", (sys.argv[2], 45001))
    except OSError:
        pass
    time.sleep(.1)
PYTHON
pids+=("$!")
poll 20 test -s "$work/udp.received"
old="${pids[3]}"
kill "$old"
wait "$old" || true
# Keep app socket and sender running; only the overlay endpoint loses keys.
sleep 1
python3 -c 'import time; print(time.monotonic())' > "$work/udp.restart"
ip netns exec "$prefix-b1" "$here/node-exec.sh" "$work/b1" "$bin" run --id a1b2c3 --bootstrap quic://203.0.113.10:23235 --bootstrap quic://203.0.113.11:23235 > "$work/b1-restart.log" 2>&1 &
pids+=("$!")
received_after_restart() {
    python3 - "$work" <<'PYTHON'
import sys
from pathlib import Path
p = Path(sys.argv[1])
try:
    started = float((p / "udp.restart").read_text())
    received = float((p / "udp.received").read_text())
    if received > started:
        print(f"one-way UDP recovered {received-started:.2f}s after restart")
        sys.exit(0)
except ValueError:
    pass
sys.exit(1)
PYTHON
}
poll 25 received_after_restart
if direct; then
    echo "traffic recovered through an unexpected direct link" >&2
    exit 1
fi
