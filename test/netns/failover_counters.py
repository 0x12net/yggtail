"""Physical QUIC ingress counters on the receiving leaf of the NAT bench."""
import json
import subprocess


def enable_wire_counters(prefix):
    subprocess.run(["ip", "netns", "exec", prefix + "-a1", "nft", "-f", "-"],
                   input="""
table ip pathmeasure {
 counter b1 {}
 counter pub1 {}
 counter inet_relay {}
 chain input { type filter hook input priority -10; policy accept;
 ip saddr 203.0.113.22 meta l4proto udp counter name b1
 ip saddr 203.0.113.10 meta l4proto udp counter name pub1
 ip saddr 203.0.113.11 meta l4proto udp counter name inet_relay
 }
}
""", text=True, check=True, timeout=5)


def wire_bytes(prefix):
    # Count every inbound underlay packet, even on a duplicate QUIC connection.
    raw = subprocess.check_output(["ip", "netns", "exec", prefix + "-a1",
                                   "nft", "-j", "list", "table", "ip", "pathmeasure"], timeout=5)
    return {row["counter"]["name"].removesuffix("_relay"): row["counter"]["bytes"]
            for row in json.loads(raw)["nftables"] if "counter" in row}
