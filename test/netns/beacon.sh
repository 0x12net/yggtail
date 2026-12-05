#!/usr/bin/env bash
# Connect two members using encrypted beacons on an isolated Ethernet link.
set -euo pipefail
bin=$1
work=$2
here=$(cd "$(dirname "$0")" && pwd)
prefix="yt-beacon-$$"
pids=()
created=()
cleanup(){
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    for pid in "${pids[@]}"; do wait "$pid" 2>/dev/null || true; done
    for n in "${created[@]}"; do ip netns del "$prefix-$n"; done
}
trap cleanup EXIT
node(){ local n=$1; shift; ip netns exec "$prefix-$n" "$here/node-exec.sh" "$work/$n" "$bin" "$@"; }
mkdir "$work/admin"
"$bin" net init --id a1b2c3 --base-domain test.lab --dir "$work/admin" >/dev/null
for n in a b; do
    ip netns add "$prefix-$n"
    created+=("$n")
    mkdir -p "$work/$n"/{etc,lib,run}
    cp /etc/{group,passwd,nsswitch.conf} "$work/$n/etc/"
    key=$(node "$n" keygen --out "$work/$n/key" --json | jq -er .key)
    "$bin" net add-node --dir "$work/admin" --name "$n" --key "$key" >/dev/null
done
ip -n "$prefix-a" link add lan type veth peer name lan netns "$prefix-b"
for n in a b; do
    ip -n "$prefix-$n" link set lo up
    ip -n "$prefix-$n" link set lan up
    ip -n "$prefix-$n" addr add "fe80::$n/64" dev lan nodad
    node "$n" join --manifest "$work/admin/network.signed" --key "$work/$n/key" --no-start >/dev/null
    printf '%s\n' '{"log_level":"debug","firewall":"none","dns":{"enabled":false},"multicast":{"enabled":true,"include":["lan"]}}' > "$work/$n/etc/yggtail/a1b2c3/config.hjson"
done
# Passive Ethernet capture verifies the private multicast wire format.
ip netns exec "$prefix-a" python3 - "$work" <<'PY' &
import socket,sys,pathlib,struct,ipaddress,time
work=pathlib.Path(sys.argv[1])
sock=socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x86dd))
sock.bind(('lan',0))
sock.settimeout(12)
(work/'capture-ready').touch()
seen=set()
until=time.monotonic()+20
while time.monotonic()<until and len(seen)<2:
    pkt=sock.recv(2048)
    if pkt[20]!=17 or pkt[38:54]!=ipaddress.IPv6Address('ff02::fd5a').packed or pkt[56:58]!=struct.pack('!H',9001):continue
    length=struct.unpack('!H',pkt[58:60])[0]
    if length!=8+44:raise ValueError(f'Unexpected plaintext advertisement length {length-8}')
    seen.add(pkt[62:106])
if len(seen)<2: raise RuntimeError('insufficient unique beacons captured')
PY
sniffer=$!
pids+=("$sniffer")
for i in {1..50}; do [[ -e "$work/capture-ready" ]] && break; sleep .1; done
for n in a b; do
    ip netns exec "$prefix-$n" "$here/node-exec.sh" "$work/$n" "$bin" run --id a1b2c3 >"$work/$n.log" 2>&1 &
    pids+=("$!")
done
for n in a b; do
    found=0
    for i in {1..120}; do
        if node "$n" peers --json 2>/dev/null | jq -e 'any(.[]; .up and (.remote_addr|startswith("[fe80:")))' >/dev/null; then found=1; break; fi
        sleep .2
    done
    if ((found==0)); then cat "$work/"{a,b}.log >&2; exit 1; fi
done
addr=$(node b status --json | jq -er .self.address)
ip netns exec "$prefix-a" ping -6 -n -c 1 -w 6 "$addr" >/dev/null
wait "$sniffer"
