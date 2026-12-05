#!/usr/bin/env bash
set -euo pipefail
for i in {1..100}; do [[ -S /run/systemd/private ]] && break; sleep .1; done
systemctl start systemd-resolved
# getent resolves through resolved (reverse lookups of network addresses).
sed -i "s/^hosts:.*/hosts: files resolve [!UNAVAIL=return] dns/" /etc/nsswitch.conf
# Keep two tun devices open so that resolved sees both links with carrier.
python3 - <<'PY' &
import os, fcntl, struct, signal
fds=[]
for name in (b'yt-a',b'yt-b'):
    fd=os.open('/dev/net/tun',os.O_RDWR)
    fcntl.ioctl(fd,0x400454ca,struct.pack('16sH',name,0x1001))
    fds.append(fd)
signal.pause()
PY
for i in {1..50}; do [[ -e /sys/class/net/yt-b ]] && break; sleep .1; done
for n in a b; do ip link set "yt-$n" up; done
ip addr add fda1:b2c3::1/32 dev yt-a nodad
# A second address with a free port 53 for the resolv.conf refusal checks.
ip addr add fda1:b2c3::2/32 dev yt-a nodad
ip addr add fdd4:e5f6::1/32 dev yt-b nodad
server() {
  local name=$1 addr=$2 port=$3 answer=$4
  dnsmasq --no-daemon --keep-in-foreground --user=root --no-resolv --no-hosts --conf-file=/dev/null --bind-interfaces --listen-address="$addr" --port="$port" --address="/probe.test/$answer" --log-queries --log-facility=- >"/tmp/$name.log" 2>&1 &
}
server a fda1:b2c3::1 53 2001:db8::a
server b fdd4:e5f6::1 5353 2001:db8::b
sleep .2
resolvectl dns yt-a fda1:b2c3::1
resolvectl dns yt-b '[fdd4:e5f6::1]:5353'
resolvectl default-route yt-b yes
resolvectl domain yt-a '~.'
query(){ resolvectl query --cache=no --legend=no --type=AAAA "$1.probe.test"; }
query all | grep -F 2001:db8::a
if grep -Fq all.probe.test /tmp/b.log; then echo "unexpected query on default-route interface" >&2; exit 1; fi
resolvectl domain yt-b '~split.probe.test'
query split | grep -F 2001:db8::b
resolvectl domain yt-b '~.'
query double
sleep .2
for n in a b; do grep -F 'double.probe.test' "/tmp/$n.log"; done
resolvectl revert yt-a
resolvectl revert yt-b
systemd --version | head -1
/modes -test.v -test.timeout=60s
