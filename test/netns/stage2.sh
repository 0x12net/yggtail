#!/usr/bin/env bash
set -euo pipefail
bin=${1:?expected yggtail binary}
work=${2:?expected temporary directory}
here=$(cd "$(dirname "$0")" && pwd)
prefix="yt-policy-$$"
nodes=(pub1 a1 a2 b1)
declare -A names=([pub1]=nas [a1]=laptop [a2]=monitor [b1]=router)
pids=()
cleanup(){
    local code=$?
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    for pid in "${pids[@]}"; do wait "$pid" 2>/dev/null || true; done
    if ((code)); then tail -n 35 "$work"/*.log >&2 || true; fi
    "$here/topology.sh" down "$prefix"
}
"$here/topology.sh" up "$prefix" persistent
trap cleanup EXIT

node(){
    local n=$1; shift
    ip netns exec "$prefix-$n" "$here/node-exec.sh" "$work/$n" "$@"
}
ctl(){ local n=$1; shift; node "$n" "$bin" "$@"; }
admin(){ "$bin" net "$@" --dir "$work/admin"; }
mkdir "$work/admin"
admin init --id a1b2c3 --base-domain host.server
for n in "${nodes[@]}"; do
    mkdir -p "$work/$n"/{etc,lib,run}
    cp /etc/{group,passwd,nsswitch.conf} "$work/$n/etc/"
    key=$(ctl "$n" keygen --json --out "$work/$n/key" | jq -er .key)
    admin add-node --name "${names[$n]}" --key "$key"
done
# Extra manifest identities exercise selectors independently of overlapping tags.
for name in phone workstation media guest tablet; do
    key=$("$bin" keygen --out "$work/$name.key" --json | jq -er .key)
    admin add-node --name "$name" --key "$key"
done
# Use a deterministic external DNS server on the public underlay. Every name
# reaching it returns the same documentation address so forwarding is observable.
ip netns exec "$prefix-pub1" python3 -u - <<'PY' >"$work/upstream.log" 2>&1 &
import socket,struct
sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
sock.bind(("203.0.113.10",15353))
while True:
    data, source=sock.recvfrom(4096)
    pos=12
    while data[pos]:
        pos+=1+data[pos]
    end=pos+5
    head=data[:2]+struct.pack("!HHHHH",0x8180,1,1,0,0)
    answer=b"\xc0\x0c"+struct.pack("!HHIH",1,1,60,4)+socket.inet_aton("192.0.2.42")
    sock.sendto(head+data[12:end]+answer,source)
PY
pids+=("$!")
jq -r '.payload | @base64d' "$work/admin/network.signed" |
jq '
 .network.nameservers=["203.0.113.10:15353"] |
 .nodes |= map(
    if .name=="nas" then .tags=["server","k8s"] | .domains=["git.example.com","re:^(wiki|docs)\\.corp\\.test$"]
    elif .name=="laptop" then .tags=["dev"]
    elif .name=="monitor" then .tags=["k8s","devbox"]
    elif .name=="router" then .tags=["admin"]
    elif .name=="guest" then .tags=["guest"]
    elif .name=="tablet" then .tags=["family"]
    else . end) |
 .acl=[
    {from:["tag:admin"],to:["*"],ports:["*"]},
    {from:["*"],to:["*"],ports:["icmp"]},
    {from:["*"],to:["tag:server"],ports:["tcp/22","tcp/80","tcp/443"]},
    {from:["laptop"],to:["nas"],ports:["tcp/445"]},
    {from:["monitor"],to:["*"],ports:["tcp/9100"]},
    {from:["tag:k8s"],to:["tag:k8s"],ports:["*"]},
    {from:["tag:dev"],to:["tag:devbox"],ports:["tcp/3000-3999","udp/5353"]},
    {from:["tag:guest"],to:["media"],ports:["tcp/8096"]},
    {from:["tag:admin","tag:family"],to:["subnet:router"],ports:["*"]},
    {from:["subnet:router"],to:["nas"],ports:["tcp/22"]}
 ]' > "$work/admin/network.hjson"
admin sign
invite=$(admin invite --bootstrap tls://203.0.113.10:23235 --json | jq -er .invite)
declare -A addr
nft=$(command -v nft)
for n in "${nodes[@]}"; do
    if [[ $n == pub1 ]]; then join=(--manifest "$work/admin/network.signed"); else join=("$invite"); fi
    ctl "$n" join "${join[@]}" --key "$work/$n/key" --no-start
    printf '%s\n' '{"firewall":"nftables","dns":{"enabled":true,"systemd_resolved":"off","nameservers":["network"]}}' > "$work/$n/etc/yggtail/a1b2c3/config.hjson"
    # An nft wrapper that rejects the manifest ACL (but not the deny-all table)
    # while $work/<node>/nft-broken exists (task 6.11).
    mkdir -p "$work/$n/bin"
    cat > "$work/$n/bin/nft" <<EOF
#!/usr/bin/env bash
input=\$(cat)
if [[ -e "$work/$n/nft-broken" && \$input == *'comment "acl['* ]]; then echo "nft: simulated failure" >&2; exit 1; fi
printf '%s\n' "\$input" | exec "$nft" "\$@"
EOF
    chmod +x "$work/$n/bin/nft"
    # Start the binary as the background PID so TERM reaches the daemon.
    PATH="$work/$n/bin:$PATH" ip netns exec "$prefix-$n" "$here/node-exec.sh" "$work/$n" "$bin" run --id a1b2c3 > "$work/$n.log" 2>&1 &
    pids+=("$!")
done
end=$((SECONDS+90))
for n in "${nodes[@]}"; do
    until addr[$n]=$(ctl "$n" status --json 2>/dev/null | jq -er 'select(.state=="active") | .self.address'); do
        ((SECONDS<end)) || { echo "$n failed to activate" >&2; exit 1; }; sleep .2
    done
    printf 'nameserver %s\n' "${addr[$n]}" > "$work/$n/etc/resolv.conf"
done
# Verify DNS with ordinary system clients and check the local forwarding path.
for n in "${nodes[@]}"; do
    for host in nas.host.server x.nas.host.server; do node "$n" ping -6 -n -w 5 -c 1 "$host" >/dev/null; done
    for host in git.example.com wiki.corp.test; do
        [[ $(node "$n" dig +short +time=2 +tries=1 "$host" AAAA) == "${addr[pub1]}" ]]
    done
    [[ $(node "$n" dig +tcp +short +time=2 +tries=1 google.com A) == 192.0.2.42 ]]
    [[ $(node "$n" dig +short +time=2 +tries=1 -x "${addr[pub1]}") == nas.host.server. ]]
done

check(){
    local expected=$1 rule=$2; shift 2
    local output code=0
    output=$(ctl a1 acl check "$@" --id a1b2c3) || code=$?
    if [[ $expected == allow ]]; then
        [[ $code == 0 && $output == "allow (acl[$rule])" ]] || { echo "$*: unexpected $output ($code)" >&2; return 1; }
    else
        [[ $code == 1 && $output == deny ]] || { echo "$*: unexpected $output ($code)" >&2; return 1; }
    fi
}
check allow 0 router laptop udp/9
check allow 1 laptop nas icmp
check allow 2 guest nas tcp/443
check allow 3 laptop nas tcp/445
check allow 4 monitor laptop tcp/9100
check allow 5 nas monitor udp/42
check allow 6 laptop monitor tcp/3999
check allow 7 guest media tcp/8096
check allow 8 tablet subnet:router udp/42
check allow 9 subnet:router nas tcp/22
check deny - workstation nas tcp/445
check deny - guest subnet:router tcp/22
check deny - laptop monitor tcp/4000
ctl pub1 acl show | grep 'yggtail_a1b2c3' >/dev/null

# Test the actual input chain using identical destination ports from two identities.
ip netns exec "$prefix-a2" python3 -u - "${addr[a2]}" <<'PY' >"$work/service.log" 2>&1 &
import socket,sys
sock=socket.socket(socket.AF_INET6,socket.SOCK_STREAM)
sock.bind((sys.argv[1],445))
sock.listen()
while True:
    conn,_=sock.accept()
    conn.sendall(b"ok")
    conn.close()
PY
pids+=("$!")
connect(){
    node "$1" python3 - "${addr[a2]}" <<'PY'
import socket,sys
try:
    with socket.create_connection((sys.argv[1],445),timeout=2) as s:
        assert s.recv(2)==b"ok"
except OSError:
    sys.exit(1)
PY
}
for attempt in {1..5}; do
    if connect pub1; then break; fi
    if [[ $attempt == 5 ]]; then echo "allowed service unreachable" >&2; exit 1; fi
    sleep .2
done
if connect a1; then echo "disallowed TCP connection succeeded" >&2; exit 1; fi
if node a1 dig @"${addr[pub1]}" +short +time=1 +tries=1 git.example.com AAAA >/dev/null 2>&1; then
    echo "network DNS request reached the local-only resolver" >&2; exit 1
fi

# Task 6.11: when nft cannot load the manifest ACL, the node falls back to the
# deny-all table, reports acl: error and restores the ACL on a later retry.
acl_state(){
    local want=$1 deadline=$((SECONDS+$2)) result=
    until result=$(ctl a2 status --json 2>/dev/null) && jq -e --arg a "$want" --argjson s "$3" '.acl == $a and .serial == $s' <<< "$result" >/dev/null; do
        ((SECONDS<deadline)) || { echo "a2 did not reach acl $want at serial $3; last status: $result" >&2; return 1; }
        sleep .5
    done
}
touch "$work/a2/nft-broken"
jq '.nodes |= map(if .name=="workstation" then .tags=["spare"] else . end)' "$work/admin/network.hjson" > "$work/admin/next.hjson"
mv "$work/admin/next.hjson" "$work/admin/network.hjson"
admin sign
serial=$(admin verify --json | jq -er .serial)
cp "$work/admin/network.signed" "$work/a2/update.signed"
ctl a2 net publish "$work/a2/update.signed"
acl_state error 30 "$serial"
ctl a2 acl show > "$work/a2-denyall.nft"
if grep -q 'comment "acl\[' "$work/a2-denyall.nft"; then echo "manifest ACL kept after a failed apply" >&2; exit 1; fi
grep -q 'iifname "yggtail-a1b2c3" jump in_ygg' "$work/a2-denyall.nft"
if connect pub1; then echo "allowed service reachable with the deny-all table" >&2; exit 1; fi
rm "$work/a2/nft-broken"
acl_state nftables 75 "$serial"
grep -q 'comment "acl\[' <(ctl a2 acl show)
for attempt in {1..5}; do
    if connect pub1; then break; fi
    if [[ $attempt == 5 ]]; then echo "manifest ACL not restored after recovery" >&2; exit 1; fi
    sleep .2
done
if connect a1; then echo "disallowed TCP connection succeeded after recovery" >&2; exit 1; fi

for pid in "${pids[@]:1:4}"; do kill "$pid"; done
for pid in "${pids[@]:1:4}"; do wait "$pid"; done
pids=("${pids[0]}" "${pids[5]}")
for n in "${nodes[@]}"; do
    if ip netns exec "$prefix-$n" nft list table inet yggtail_a1b2c3 >/dev/null 2>&1; then
        echo "$n retained its nft table after shutdown" >&2; exit 1
    fi
done
