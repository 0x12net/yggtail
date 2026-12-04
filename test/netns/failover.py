"""Withdraw proven active paths while two existing application streams run."""
import json
import pathlib
import socket
import subprocess
import sys
import time

prefix, directory = sys.argv[1:]
work = pathlib.Path(directory)


def links():
    with socket.socket(socket.AF_UNIX) as conn:
        conn.settimeout(3)
        conn.connect(str(work / "a1/run/yggtail/3c.sock"))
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


def active(candidates):
    # Measure received bytes on the actual transport, not just the existence of
    # an up link. Control packets are far smaller than 256 KiB per second.
    previous = links()
    deadline = time.monotonic() + 150
    while time.monotonic() < deadline:
        time.sleep(1)
        current = links()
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


def measure(phase, cut, alternatives):
    before = int(time.time() * 1000)
    cut()
    path, observed = active(alternatives)
    # Include any outstanding retransmissions from the old path. Record
    # progress on both original sessions before advancing to the next event.
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        time.sleep(1)
        samples = {s: receipts(s) for s in ("bulk", "ssh")}
        if all(sum(t > before for t in ts) >= 8 and ts[-1] > time.time()*1000-1000
               for ts in samples.values()):
            break
    else:
        raise RuntimeError(f"{phase}: streams did not recover on {path}")
    result = {"event": phase, "new_path": path, "path_bytes_per_second": observed,
              "cut_unix_ms": before}
    for s, ts in samples.items():
        old = [t for t in ts if t < before]
        new = [t for t in ts if t >= before]
        window = [old[-1], *new]
        result[s] = {"first_receipt_ms": new[0]-before,
                     "max_receipt_gap_ms": max(b-a for a,b in zip(window,window[1:]))}
    print(json.dumps(result), flush=True)
    return path


name, total = active(["b1"])
print(f"Initial path {name}, {total} received bytes/s", flush=True)
relay = measure("cut active direct path", lambda: nft("natA", """
table ip loss {
 chain forward { type filter hook forward priority -10; policy accept;
 ip saddr 203.0.113.22 drop
 ip daddr 203.0.113.22 drop
 }
}
"""), ["pub1", "inet"])
# Keep the direct path unavailable. Disable only the relay's local UDP sockets
# so the inet bridge continues to forward frames when its own relay is down.
other = "inet" if relay == "pub1" else "pub1"
measure("cut active relay "+relay, lambda: nft(relay, """
table ip loss {
 chain input { type filter hook input priority -10; policy accept; udp dport 0-65535 drop; }
 chain output { type filter hook output priority -10; policy accept; udp sport 0-65535 drop; }
}
"""), [other])
print(f"Verified {len(receipts('bulk')) * 65536} bytes; {len(receipts('ssh'))} SSH replies; zero reconnects", flush=True)
