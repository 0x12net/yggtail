#!/bin/bash
set -euo pipefail
work=/work
mkdir -p "$work/admin"
pids=()
cleanup() {
    local status=$?
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    if ((status != 0)); then
        for log in "$work"/*.log; do echo "== $log"; tail -n 60 "$log"; done
    fi
}
trap cleanup EXIT

for ns in srv cli; do
    ip netns add "$ns"
    ip -n "$ns" link set lo up
    mkdir -p "$work/$ns"/{etc,lib,run}
    cp /etc/{group,passwd,nsswitch.conf} "$work/$ns/etc/"
    printf '127.0.0.1 localhost\n203.0.113.10 vpn.test www.test\n' > "$work/$ns/etc/hosts"
done
ip -n srv link add eth0 type veth peer eth0 netns cli
ip -n srv address add 203.0.113.10/24 dev eth0
ip -n cli address add 203.0.113.20/24 dev eth0
ip -n srv link set eth0 up
ip -n cli link set eth0 up

# Run a command in a namespace with its own /etc, /var/lib and /run.
in_ns() {
    local ns=$1
    shift
    ip netns exec "$ns" unshare -m sh -c 'mount --make-rprivate / && mount --bind "$1/etc" /etc && mount --bind "$1/lib" /var/lib && mount --bind "$1/run" /run && shift && exec "$@"' sh "$work/$ns" "$@"
}

# The website: HTTPS on 127.0.0.1:4443 behind the same port 443.
openssl req -x509 -newkey ed25519 -nodes -days 1 -subj /CN=www.test -addext subjectAltName=DNS:www.test \
    -keyout "$work/site.key" -out "$work/site.crt" 2>/dev/null
mkdir -p "$work/www"
echo hello-from-website > "$work/www/index.html"
cat > "$work/nginx.conf" <<NGINX
load_module /usr/lib/nginx/modules/ngx_stream_module.so;
daemon off;
pid $work/nginx.pid;
error_log $work/nginx.log info;
events {}
stream {
  map \$ssl_preread_server_name \$backend {
    vpn.test  127.0.0.1:8443;
    default   127.0.0.1:4443;
  }
  server {
    listen 443;
    ssl_preread on;
    proxy_pass \$backend;
  }
}
http {
  access_log off;
  server {
    listen 127.0.0.1:4443 ssl;
    ssl_certificate $work/site.crt;
    ssl_certificate_key $work/site.key;
    root $work/www;
  }
}
NGINX
ip netns exec srv nginx -c "$work/nginx.conf" &
pids+=("$!")

admin() { yggtail net "$@" --dir "$work/admin"; }
admin init --id a1b2c3 --base-domain test.lab >/dev/null
declare -A pub
for n in srv cli; do
    pub[$n]=$(in_ns "$n" yggtail keygen --out "$work/$n/node.key" --json | jq -er .key)
    admin add-node --name "$n" --key "${pub[$n]}" >/dev/null
done
printf '%s\n' 'test fixture passphrase' > "$work/pass"
admin invite --name srv --passphrase-file "$work/pass" --out "$work/srv/node.invite" >/dev/null 2>&1
in_ns srv yggtail join "$work/srv/node.invite" --key-file "$work/srv/node.key" --passphrase-file "$work/pass" >/dev/null
admin invite --name cli --bootstrap tls://vpn.test:443 --passphrase-file "$work/pass" --out "$work/cli/node.invite" >/dev/null 2>&1
in_ns cli yggtail join "$work/cli/node.invite" --key-file "$work/cli/node.key" --passphrase-file "$work/pass" >/dev/null

# Both nodes listen on loopback only: the proxy is the sole path between them.
base='"firewall":"none","log_level":"debug","multicast":{"enabled":false},"nat":{"upnp":false,"hole_punching":false},"dns":{"enabled":false}'
printf '{%s,"listen":["tls://127.0.0.1:8443"],"advertise":["tls://vpn.test:443"]}\n' "$base" > "$work/srv/etc/yggtail/a1b2c3/config.hjson"
printf '{%s,"listen":["tls://127.0.0.1:23235"]}\n' "$base" > "$work/cli/etc/yggtail/a1b2c3/config.hjson"
for n in srv cli; do
    in_ns "$n" yggtail run --id a1b2c3 >"$work/$n.log" 2>&1 &
    pids+=("$!")
done

deadline=$((SECONDS + 60))
until [[ $(in_ns cli yggtail status --id a1b2c3 --json 2>/dev/null | jq -r .state) == active ]] &&
      in_ns srv yggtail peers --id a1b2c3 --json 2>/dev/null | jq -e '[.. | objects | select(has("remote_addr") and .up and .inbound)] | length > 0' >/dev/null; do
    if ((SECONDS >= deadline)); then echo "no link through the SNI proxy" >&2; exit 1; fi
    sleep .5
done
links=$(in_ns srv yggtail peers --id a1b2c3 --json)
# The accepted link carries the proxy's loopback address, not the client's.
jq -e '[.. | objects | select(has("remote_addr") and .inbound)] | all(.remote_addr | test("127\\.0\\.0\\.1"))' <<< "$links" >/dev/null || { echo "link bypassed the proxy: $links" >&2; exit 1; }
in_ns cli yggtail peers --id a1b2c3 --json | jq -e '[.. | objects | select(has("uri") and .up)] | any(.uri | startswith("tls://vpn.test:443"))' >/dev/null
addr=$(in_ns srv yggtail status --id a1b2c3 --json | jq -er '.self.address')
# The node joins active, so allow ironwood a few seconds to converge after the link comes up.
deadline=$((SECONDS + 30))
until ip netns exec cli ping -6 -n -W 1 -c 1 "$addr" >/dev/null; do
    if ((SECONDS >= deadline)); then echo "no mesh traffic through the SNI proxy" >&2; exit 1; fi
done
# The website keeps working on the shared port.
site=$(ip netns exec cli curl -sS --resolve www.test:443:203.0.113.10 --cacert "$work/site.crt" https://www.test/)
[[ $site == hello-from-website ]]
echo "node reached through tls://vpn.test:443; website served on the same port"
