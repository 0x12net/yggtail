"""Timestamp one-way mesh datagrams and inner SSH TCP segments at one leaf."""
import os
import pathlib
import select
import socket
import struct
import sys
import time

address, remote, directory, name = sys.argv[1:]
port = 4223
probe_header = struct.Struct("!QQ")
work = pathlib.Path(directory)
with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as udp, \
        socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3)) as capture, \
        socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3)) as lan, \
        (work / (name + "-udp.tsv")).open("w", buffering=1) as deliveries, \
        (work / (name + "-relay-udp.tsv")).open("w", buffering=1) as relay_wire, \
        (work / (name + "-ssh-segments.tsv")).open("w", buffering=1) as segments:
    udp.bind((address, port))
    capture.bind(("yggtail-a1b2c3", 0))
    lan.bind(("lan", 0))
    sequence = 0
    send_probes = os.environ.get("YGGTAIL_FAILOVER_PASSIVE", "1") == "0"
    next_send = time.monotonic()
    while True:
        if send_probes and time.monotonic() >= next_send:
            udp.sendto(probe_header.pack(time.time_ns() // 1000000, sequence), (remote, port))
            sequence += 1
            next_send = time.monotonic() + 0.1
        timeout = max(0, next_send - time.monotonic()) if send_probes else None
        ready, _, _ = select.select([capture, udp, lan], [], [], timeout)
        if udp in ready:
            message, peer = udp.recvfrom(256)
            if len(message) == probe_header.size and peer[0] == remote and peer[1] == port:
                sent, seq = probe_header.unpack(message)
                print(time.time_ns() // 1000000, sent, seq, sep="\t", file=deliveries)
        if lan in ready:
            packet = lan.recv(65535)
            if len(packet) >= 28 and packet[0] >> 4 == 4 and packet[9] == socket.IPPROTO_UDP:
                source = socket.inet_ntoa(packet[12:16])
                if source in ("203.0.113.10", "203.0.113.11"):
                    print(time.time_ns() // 1000000, source, len(packet), sep="\t", file=relay_wire)
        if capture in ready:
            packet = capture.recv(65535)
            if len(packet) < 60 or packet[0] >> 4 != 6 or packet[6] != socket.IPPROTO_TCP:
                continue
            sport, dport, seq, ack = struct.unpack_from("!HHII", packet, 40)
            if 2222 not in (sport, dport):
                continue
            size = len(packet) - 40 - (packet[52] >> 4) * 4
            print(time.time_ns() // 1000000, sport, dport, seq, ack, size, sep="\t", file=segments)
