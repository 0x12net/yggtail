#!/usr/bin/env bash
# Node a1 misses the admission of a new smallest-ID tree root, then rejoins
# with its previous membership view. Both admission and root removal must
# propagate over authenticated sessions through the routing tree.
set -euo pipefail
bin=${1:?expected yggtail binary}
work=${2:?expected temporary directory}
here=$(cd "$(dirname "$0")" && pwd)
prefix="yt-tree-root-$$"
declare -A key keyfile pid
nodes=(pub1 a1 a2 b1)
cleanup(){
    local code=$?
    for p in "${pid[@]}"; do kill "$p" 2>/dev/null || true; done
    for p in "${pid[@]}"; do wait "$p" || true; done
    if ((code)); then tail -n 30 "$work"/*.log >&2 || true; fi
    "$here/topology.sh" down "$prefix"
}
"$here/topology.sh" up "$prefix" persistent
trap cleanup EXIT
node(){ local n=$1; shift; ip netns exec "$prefix-$n" "$here/node-exec.sh" "$work/$n" "$bin" "$@"; }
admin(){ "$bin" net "$@" --dir "$work/admin"; }
start(){
    local n=$1
    ip netns exec "$prefix-$n" "$here/node-exec.sh" "$work/$n" "$bin" run --id a1b2c3 >>"$work/$n.log" 2>&1 &
    pid[$n]=$!
}
stop(){
    local n=$1
    kill "${pid[$n]}"
    wait "${pid[$n]}" || true
    unset "pid[$n]"
}
poll(){
    local duration=$1; shift
    local deadline=$((SECONDS+duration))
    until "$@"; do
        if ((SECONDS>=deadline)); then
            echo "Timed out waiting for $*" >&2
            return 1
        fi
        sleep .2
    done
}
serial(){ admin verify --json | jq -er .serial; }
current(){
    local n=$1 expected=$2
    node "$n" status --json 2>/dev/null | jq -e --argjson s "$expected" '.state=="active" and .serial==$s and .links_count>0' >/dev/null
}
all_current(){
    local expected=$1 n; shift
    for n in "$@"; do current "$n" "$expected" || return 1; done
}
removed(){
    node "$1" status --json 2>/dev/null | jq -e --argjson s "$2" '.state=="pending" and .serial==$s and .links_count==0' >/dev/null
}
root_is(){
    python3 - "$work/$1/run/yggtail/a1b2c3.sock" "${key[$1]}" "${key[$2]}" <<'PY'
import json, socket, sys
try:
    with socket.socket(socket.AF_UNIX) as conn:
        conn.settimeout(1)
        conn.connect(sys.argv[1])
        conn.sendall(b'{"request":"getTree","arguments":{}}\n')
        rows = json.load(conn.makefile())["response"]["tree"]
    parents = {row["key"]: row["parent"] for row in rows}
    current = sys.argv[2]
    seen = set()
    while current not in seen:
        seen.add(current)
        parent = parents[current]
        if parent == current:
            sys.exit(0 if current == sys.argv[3] else 1)
        current = parent
except (OSError, KeyError, ValueError, TypeError):
    pass
sys.exit(1)
PY
}
all_root(){
    local root=$1 n; shift
    for n in "$@"; do root_is "$n" "$root" || return 1; done
}
join_node(){
    local n=$1 actual config
    admin invite --name "$n" --passphrase-file "$work/pass" --out "$work/$n/node.invite" >/dev/null
    actual=$(node "$n" join "$work/$n/node.invite" --key-file "${keyfile[$n]}" --passphrase-file "$work/pass" --json | jq -er .key)
    [[ $actual == "${key[$n]}" ]]
    config='{"firewall":"none","dns":{"enabled":false},"multicast":{"enabled":false},"nat":{"hole_punching":false,"upnp":false},"links":{"persistent":1}}'
    if [[ $n == a1 ]]; then
        # The stale node may initiate links but cannot receive remote pushes.
        # This ensures catchup depends on gossip over the new tree.
        config=$(jq -c '.listen=["tls://127.0.0.1:23235"]' <<<"$config")
    fi
    printf '%s\n' "$config" > "$work/$n/etc/yggtail/a1b2c3/config.hjson"
}
mkdir "$work/admin"
printf '%s\n' 'test fixture passphrase' > "$work/pass"
chmod 600 "$work/pass"
for n in "${nodes[@]}"; do
    mkdir -p "$work/$n"/{etc,lib,run}
    cp /etc/{group,passwd,nsswitch.conf} "$work/$n/etc/"
done
# Generate all credentials first and assign positions by lexicographic node
# ID. b1 must be the smallest, pub1 the smallest of the initial members.
for i in 0 1 2 3; do
    file="$work/node-$i.key"
    id=$("$bin" keygen --out "$file" --json | jq -er .key)
    printf '%s %s\n' "$id" "$file" >> "$work/key-order"
done
order=(b1 pub1 a1 a2)
i=0
while read -r id file; do
    n=${order[$i]}
    key[$n]=$id
    keyfile[$n]=$file
    ((i+=1))
done < <(LC_ALL=C sort "$work/key-order")

admin init --id a1b2c3 --base-domain mesh.test
admin add-node --name pub1 --key "${key[pub1]}" --address 203.0.113.10
for n in a1 a2; do admin add-node --name "$n" --key "${key[$n]}"; done
initial=$(serial)
for n in pub1 a1 a2; do join_node "$n"; start "$n"; done
poll 40 all_current "$initial" pub1 a1 a2
poll 30 all_root pub1 pub1 a1 a2
stop a1


admin add-node --name b1 --key "${key[b1]}"
latest=$(serial)
join_node b1
start b1
poll 40 all_current "$latest" pub1 a2 b1
poll 30 all_root b1 pub1 a2 b1
echo "New smallest ID became the routing root while a1 was offline."
start a1
poll 40 current a1 "$latest"
poll 30 all_root b1 pub1 a1 a2 b1
if grep -q 'Accepted pushed manifest' "$work/a1.log"; then
    echo "Stale node caught up through a push rather than gossip" >&2
    exit 1
fi
echo "Stale a1 caught up through gossip on the new tree without a push."

admin remove-node --name b1
latest=$(serial)
node pub1 net publish --local "$work/admin/network.signed"
poll 30 all_current "$latest" pub1 a1 a2
poll 20 removed b1 "$latest"
poll 30 all_root pub1 pub1 a1 a2
echo "Tree root removal reached all nodes; remaining members elected pub1."
