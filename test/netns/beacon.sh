#!/usr/bin/env bash
# Connect two members using encrypted beacons on an isolated Ethernet segment,
# then replay a captured beacon from a third member's address: the pinned dial must fail.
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
ip netns add "$prefix-sw"
created+=(sw)
ip -n "$prefix-sw" link add name sw0 type bridge mcast_snooping 0
ip -n "$prefix-sw" link set sw0 up
declare -A keys
printf '%s\n' 'test fixture passphrase' > "$work/pass"
for n in a b c; do
    ip netns add "$prefix-$n"
    created+=("$n")
    mkdir -p "$work/$n"/{etc,lib,run}
    cp /etc/{group,passwd,nsswitch.conf} "$work/$n/etc/"
    keys[$n]=$(node "$n" keygen --out "$work/$n/key" --json | jq -er .key)
    "$bin" net add-node --dir "$work/admin" --name "$n" --key "${keys[$n]}" >/dev/null
    ip -n "$prefix-$n" link add lan type veth peer name "p$n" netns "$prefix-sw"
    ip -n "$prefix-sw" link set "p$n" master sw0 up
done
for n in a b c; do
    ip -n "$prefix-$n" link set lo up
    ip -n "$prefix-$n" link set lan addrgenmode none
    ip -n "$prefix-$n" link set lan up
    ip -n "$prefix-$n" addr add "fe80::$n/64" dev lan nodad
    "$bin" net invite --dir "$work/admin" --name "$n" --passphrase-file "$work/pass" --out "$work/$n/node.invite" >/dev/null 2>&1
    node "$n" join "$work/$n/node.invite" --key-file "$work/$n/key" --passphrase-file "$work/pass" >/dev/null
done
for n in a b; do
    printf '%s\n' '{"log_level":"debug","firewall":"none","dns":{"enabled":false},"multicast":{"enabled":true,"include":["lan"]}}' > "$work/$n/etc/yggtail/a1b2c3/config.hjson"
done
# Passive Ethernet capture on b verifies the private multicast wire format and
# keeps one beacon of a (a packet socket does not see a's own multicast).
ip netns exec "$prefix-b" python3 - "$work" <<'PY' &
import socket,sys,pathlib,struct,ipaddress,time
work=pathlib.Path(sys.argv[1])
sock=socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x86dd))
sock.bind(('lan',0))
sock.settimeout(12)
(work/'capture-ready').touch()
seen=set()
own=None
srcs=set()
until=time.monotonic()+20
while time.monotonic()<until and (len(seen)<2 or own is None):
    pkt=sock.recv(2048)
    if pkt[20]!=17 or pkt[38:54]!=ipaddress.IPv6Address('ff02::fd5a').packed or pkt[56:58]!=struct.pack('!H',9001):continue
    length=struct.unpack('!H',pkt[58:60])[0]
    if length!=8+76:raise ValueError(f'Unexpected beacon length {length-8}')
    seen.add(pkt[62:138]); srcs.add(str(ipaddress.IPv6Address(pkt[22:38])))
    if pkt[22:38]==ipaddress.IPv6Address('fe80::a').packed:own=pkt[62:138]
if len(seen)<2 or own is None: raise RuntimeError(f'insufficient unique beacons captured: {len(seen)} own={own is not None} srcs={srcs}')
(work/'a.beacon').write_bytes(own)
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

# c is a member listening on the port inside a's beacon, so only the key pin separates it from a.
port=$(ip netns exec "$prefix-a" ss -Hltn | awk '$4 ~ /^\[fe80::a\]/ {sub(/.*:/, "", $4); print $4; exit}')
[[ -n "$port" ]]
printf '{"log_level":"debug","firewall":"none","dns":{"enabled":false},"multicast":{"enabled":false},"listen":["tls://[::]:%s"]}\n' "$port" > "$work/c/etc/yggtail/a1b2c3/config.hjson"
ip netns exec "$prefix-c" "$here/node-exec.sh" "$work/c" "$bin" run --id a1b2c3 >"$work/c.log" 2>&1 &
pids+=("$!")
for i in {1..50}; do ip netns exec "$prefix-c" ss -Hltn | grep -q ":$port " && break; sleep .2; done
ip netns exec "$prefix-c" python3 - "$work/a.beacon" <<'PY'
import socket,sys,time
data=open(sys.argv[1],'rb').read()
idx=socket.if_nametoindex('lan')
s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM)
s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_MULTICAST_IF,idx)
s.bind(('fe80::c',0,0,idx))
for _ in range(3):
    s.sendto(data,('ff02::fd5a',9001,0,idx))
    time.sleep(1)
PY
# b decrypts the replay, dials c pinned to a's key and the handshake fails.
found=0
for i in {1..50}; do
    if grep -q "fe80::c%lan\]:$port.*pinned keys" "$work/b.log"; then found=1; break; fi
    sleep .2
done
if ((found==0)); then cat "$work/"{b,c}.log >&2; exit 1; fi
if node b peers --json | jq -e --arg c "${keys[c]}" 'any(.[]; .key == $c or (.remote_addr|startswith("[fe80::c")))' >/dev/null; then
    echo 'replayed beacon produced a link' >&2; exit 1
fi
if node c peers --json | jq -e 'any(.[]; .up)' >/dev/null; then
    echo 'replayed beacon produced a link at c' >&2; exit 1
fi
node a peers --json | jq -e --arg b "${keys[b]}" 'any(.[]; .up and .key == $b)' >/dev/null
