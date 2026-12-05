"""Check that a busy direct QUIC path stays up despite mild WAN impairment."""
import json
import pathlib
import socket
import subprocess
import sys
import time

from failover_counters import enable_wire_counters, wire_bytes

prefix, directory = sys.argv[1:]
work = pathlib.Path(directory)


def links(node):
    with socket.socket(socket.AF_UNIX) as conn:
        conn.settimeout(3)
        conn.connect(str(work / node / "run/yggtail/a1b2c3.sock"))
        conn.sendall(b'{"request":"getLinks","arguments":{}}\n')
        return [row for row in json.load(conn.makefile())["response"] if row["up"]]


def identities(node, peer):
    # Distinguish closure/reopen of the same URI using the estimated start time.
    now = time.monotonic()
    return {(r["uri"], r["inbound"]): now - r["uptime"]
            for r in links(node) if r["name"] == peer}


def receipts(stream):
    path = work / (stream + ".tsv")
    if not path.exists():
        return []
    return [int(line.split()[0]) for line in path.read_text().splitlines() if line]


def tc(*args):
    return subprocess.check_output(["ip", "netns", "exec", prefix + "-natB", "tc", *args], text=True)


# Start the experiment after bulk data has been using the direct link for five
# seconds. An up link alone does not show which transport is carrying traffic.
enable_wire_counters(prefix)
deadline = time.monotonic() + 150
previous = wire_bytes(prefix)
stable = 0
while stable < 5:
    time.sleep(1)
    current = wire_bytes(prefix)
    delta = current.get("b1", 0) - previous.get("b1", 0)
    stable = stable + 1 if delta >= 256 * 1024 and receipts("ssh") else 0
    if time.monotonic() >= deadline:
        raise RuntimeError("timed out waiting for sustained direct traffic")
    previous = current

pairs = (("a1", "b1"), ("b1", "a1"))
initial = [identities(*pair) for pair in pairs]
if not all(initial):
    raise RuntimeError("missing direct link before introducing impairment")

# All traffic from the bulk sender crosses this egress, including both its
# direct path and its alternatives. The reverse direction stays unshaped.
tc("qdisc", "replace", "dev", "wan", "root", "netem", "delay", "80ms", "20ms", "loss", "1%")
try:
    start = time.monotonic()
    wall = time.time_ns() // 1_000_000
    first = wire_bytes(prefix)
    previous = first
    alternate = []
    churn = []
    for sample in range(1, 81):
        time.sleep(max(0, start + sample - time.monotonic()))
        for pair, baseline in zip(pairs, initial):
            now = identities(*pair)
            if now.keys() != baseline.keys() or any(abs(now[k] - v) > .5 for k, v in baseline.items()):
                churn.append((sample, pair))
        current = wire_bytes(prefix)
        for relay in ("inet", "pub1"):
            # A full bulk payload through a relay is far larger than gossip.
            delta = current.get(relay, 0) - previous.get(relay, 0)
            if relay in previous and delta >= 65536:
                alternate.append((sample, relay, delta))
        previous = current
    # Demand a new verified delivery on each original stream at the end of
    # the observation window, while the qdisc is still in effect.
    boundary = time.time_ns() // 1_000_000
    deadline = time.monotonic() + 20
    confirmed = {}
    while len(confirmed) < 2 and time.monotonic() < deadline:
        for stream in ("ssh", "bulk"):
            fresh = next((t for t in receipts(stream) if t > boundary), None)
            if fresh is not None:
                confirmed[stream] = fresh - boundary
        time.sleep(.1)
    if len(confirmed) != 2:
        raise RuntimeError(f"missing end-of-window deliveries: {confirmed}")
    stats = json.loads(tc("-s", "-j", "qdisc", "show", "dev", "wan"))[0]
    result = {"duration_s": sample, "qdisc": stats,
              "direct_rx_bytes": current.get("b1", 0) - first.get("b1", 0),
              "direct_link_churn_samples": churn, "bulk_on_relay_samples": alternate}
    result["end_confirmation_ms"] = confirmed
    end = boundary
    for stream in ("bulk", "ssh"):
        times = [t for t in receipts(stream) if wall <= t <= end]
        gaps = [wall, *times, end]
        result[stream] = {"deliveries": len(times),
                          "max_gap_ms": max(b-a for a, b in zip(gaps, gaps[1:]))}
        if len(times) < 2:
            raise RuntimeError(f"{stream} stopped progressing: {result}")
    print(json.dumps(result), flush=True)
    if stats["drops"] == 0 or result["direct_rx_bytes"] <= 0 or churn or alternate:
        raise RuntimeError("loss or path stability check failed")
finally:
    tc("qdisc", "del", "dev", "wan", "root")
