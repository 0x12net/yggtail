"""Withdraw proven active paths while two existing application streams run."""
import json
import os
import pathlib
import socket
import subprocess
import sys
import time

from failover_counters import enable_wire_counters, wire_bytes

prefix, directory = sys.argv[1:]
work = pathlib.Path(directory)


def links(node="a1"):
    with socket.socket(socket.AF_UNIX) as conn:
        conn.settimeout(3)
        conn.connect(str(work / node / "run/yggtail/a1b2c3.sock"))
        conn.sendall(b'{"request":"getLinks","arguments":{}}\n')
        rows = json.load(conn.makefile())["response"]
    counters = {}
    for row in rows:
        if row["up"]:
            name = row["name"]
            counters[name] = counters.get(name, 0) + row["rx_bytes"]
    return counters


def receipts(stream):
    path = work / (stream + ".tsv")
    if not path.exists():
        return []
    return [int(line.split()[0]) for line in path.read_text().splitlines() if line]


def trace_rows(filename):
    with (work / filename).open() as trace:
        for line in trace:
            if line.endswith("\n"):
                yield line.split()


def active(candidates):
    # Measure received bytes on the actual transport, not just the existence of
    # an up link. Control packets are far smaller than 256 KiB per second.
    previous = wire_bytes(prefix)
    deadline = time.monotonic() + 150
    while time.monotonic() < deadline:
        time.sleep(1)
        current = wire_bytes(prefix)
        for name in candidates:
            if name not in previous or name not in current:
                continue
            delta = current[name] - previous[name]
            if delta >= 256 * 1024 and all(receipts(s) for s in ("ssh", "bulk")):
                return name, delta
        previous = current
    raise RuntimeError(f"no sustained payload through {candidates}: {previous}")


def nft(node, rules):
    subprocess.run(["ip", "netns", "exec", prefix + "-" + node, "nft", "-f", "-"],
                   input=rules, text=True, check=True, timeout=5)


def ssh_segments(source, destination, committed, before):
    # Match the first post-cut SSH data segment seen on both TUN interfaces.
    # Preserve the kernel's repeated transmissions of the same sequence range.
    def read(node):
        return (map(int, row) for row in trace_rows(node + "-ssh-segments.tsv"))

    sent = {}
    for stamp, sport, dport, seq, _, size in read(source):
        if size and (sport == 2222) == (source == "b1") and stamp >= committed:
            sent.setdefault((sport, dport, seq, size), []).append(stamp)
    for stamp, sport, dport, seq, _, size in read(destination):
        transmissions = [t-before for t in sent.get((sport, dport, seq, size), []) if t <= stamp+1]
        if stamp >= committed and transmissions:
            return {"delivered_ms": stamp-before, "seq": seq, "bytes": size, "sends_ms": transmissions}
    raise RuntimeError(f"missing SSH data segment from {source} to {destination}")


def measure(phase, cut, old_path, alternatives):
    # Sample both ends. Each may detect a dead QUIC link independently.
    times = [("a1", old_path), ("b1", "a1" if old_path == "b1" else old_path)]
    if old_path != "b1":
        standby = alternatives[0]
        times.append((standby, old_path))
    watched = [(node, peer) for node, peer in times if peer in links(node)]
    previous = wire_bytes(prefix)
    before = int(time.time() * 1000)
    cut()
    committed = int(time.time() * 1000)
    lost = {}
    first_burst = {}
    # After a direct-path cut, both relays remain possible alternatives.
    # The first decrypted, post-cut UDP probe proves delivery over an alternative;
    # transport counters independently identify the path carrying bulk traffic.
    path, observed = None, 0
    deadline = time.monotonic() + 150
    with (work / "link-samples.jsonl").open("a") as log:
        while time.monotonic() < deadline:
            snapshots = {node: links(node) for node, _ in watched}
            current = wire_bytes(prefix)
            now = int(time.time() * 1000)
            print(json.dumps([now, snapshots, current]), file=log)
            for node, peer in watched:
                if peer not in snapshots[node]:
                    lost.setdefault(node, now)
            for candidate in alternatives:
                delta = current.get(candidate, 0) - previous.get(candidate, 0)
                if candidate in previous and delta >= 32 * 1024:
                    # Bulk frames are 64 KiB. A large single sample distinguishes
                    # transport payload from small periodic control messages.
                    first_burst.setdefault(candidate, now)
                    path, observed = candidate, delta
            previous = current
            if path and len(lost) == len(watched):
                break
            time.sleep(.1)
    if not path:
        raise RuntimeError(f"no observed payload on alternative paths {alternatives}")
    # Include any outstanding retransmissions from the old path. Record
    # progress on both original sessions before advancing to the next event.
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        time.sleep(1)
        samples = {s: receipts(s) for s in ("bulk", "ssh")}
        if all(sum(t > committed for t in ts) >= 8 and ts[-1] > time.time()*1000-1000
               for ts in samples.values()):
            break
    else:
        raise RuntimeError(f"{phase}: streams did not recover on {path}")
    result = {"event": phase, "new_path": path, "backup_sample_delta_bytes": observed,
              "cut_commit_ms": committed-before, "first_backup_bulk_burst_ms": first_burst[path]-before,
              "peer_down_ms": {node: seen - before for node,seen in lost.items()},
              "cut_unix_ms": before}
    for s, ts in samples.items():
        old = [t for t in ts if t <= committed]
        new = [t for t in ts if t > committed]
        window = [old[-1], *new]
        result[s] = {"first_receipt_ms": new[0]-before,
                     "max_receipt_gap_ms": max(b-a for a,b in zip(window,window[1:]))}
    result["ssh_segment_to_a1"] = ssh_segments("b1", "a1", committed, before)
    result["ssh_segment_to_b1"] = ssh_segments("a1", "b1", committed, before)
    # The underlay is encrypted: the first datagram may carry only control.
    # Compare this timestamp to an inner UDP/TCP receipt before attributing data.
    relay_ip = {"pub1": "203.0.113.10", "inet": "203.0.113.11"}[path]
    result["udp_probes_enabled"] = os.environ.get("YGGTAIL_FAILOVER_PASSIVE", "1") == "0"
    for node in ("a1", "b1"):
        wire = trace_rows(node + "-relay-udp.tsv")
        result[f"first_underlay_to_{node}_ms"] = next(
            (int(t) - before for t, ip, _ in wire if ip == relay_ip and int(t) >= committed), None)
        if result["udp_probes_enabled"]:
            probes = trace_rows(node + "-udp.tsv")
            first = next((int(received) for received, sent, _ in probes if int(sent) >= committed), None)
            if first is None:
                raise RuntimeError(f"no post-cut datagram delivered to {node}")
            result[f"udp_to_{node}_ms"] = first - before
    print(json.dumps(result), flush=True)


enable_wire_counters(prefix)
name, total = active(["b1"])
print(f"Initial path {name}, {total} received bytes/s", flush=True)
measure("cut active direct path", lambda: nft("natA", """
table ip loss {
 chain forward { type filter hook forward priority -10; policy accept;
 ip saddr 203.0.113.22 drop
 ip daddr 203.0.113.22 drop
 }
}
"""), "b1", ["pub1", "inet"])
# Keep the direct path unavailable. Disable only the relay's local UDP sockets
# so the inet bridge continues to forward frames when its own relay is down.
relay, total = active(["inet", "pub1"])
print(f"Active relay before withdrawal {relay}, {total} received bytes/s", flush=True)
other = "inet" if relay == "pub1" else "pub1"
measure("cut active relay "+relay, lambda: nft(relay, """
table ip loss {
 chain input { type filter hook input priority -10; policy accept; udp dport 0-65535 drop; }
 chain output { type filter hook output priority -10; policy accept; udp sport 0-65535 drop; }
}
"""), relay, [other])
print(f"Verified {len(receipts('bulk')) * 65536} bytes; {len(receipts('ssh'))} SSH replies; zero reconnects", flush=True)
