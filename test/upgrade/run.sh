#!/usr/bin/env bash
# Run on a Linux Docker host with two native Debian packages built by contrib/deb/generate.sh.
# Usage: test/upgrade/run.sh old.deb new.deb [--link-version-change]
# old.deb must be built at or after block 23.5 (trust.json v5); an older one writes v4, which the new binary refuses.
set -euo pipefail
old=$(realpath "${1:?old .deb required}")
new=$(realpath "${2:?new .deb required}")
mode=${3:-}
[[ -z $mode || $mode == --link-version-change ]] || exit 2
repo=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
network="yt-upgrade-${work##*.}"
a="$network-a"
b="$network-b"
unit=yggtail@a1b2c3.service
enabled="etc/systemd/system/multi-user.target.wants/$unit"
config=etc/yggtail/a1b2c3
state=var/lib/yggtail/a1b2c3
cleanup() {
    local status=$?
    if ((status)); then
        for guest in "$a" "$b"; do
            docker exec "$guest" journalctl -b -u "$unit" -n 25 --no-pager >&2 || true
        done
    fi
    docker rm -f "$a" "$b" >/dev/null 2>&1 || true
    docker network rm "$network" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT
image=$(docker build -q --target systemd "$repo/test/init")
docker network create --internal "$network" >/dev/null
guest() { local name=$1; shift; docker exec "$name" "$@"; }
spawn() {
    # Never --privileged: a privileged systemd guest takes over the host console.
    # SYS_PTRACE lets the check read /proc/<pid>/exe of the sandboxed service.
    docker run -d -t --name "$1" --network "$network" --cap-add SYS_ADMIN --cap-add NET_ADMIN --cap-add SYS_PTRACE --cgroupns private \
        --memory 400m --cpus 1 --pids-limit 128 --tmpfs /run --tmpfs /tmp --tmpfs /run/lock \
        --device /dev/net/tun --mount "type=bind,src=$old,dst=/old.deb,readonly" \
        --mount "type=bind,src=$new,dst=/new.deb,readonly" "$image" >/dev/null
    ready "$1"
}
ready() {
    local end=$((SECONDS+60))
    until guest "$1" systemctl is-active --quiet multi-user.target >/dev/null 2>&1; do
        ((SECONDS < end)) || { echo "systemd unavailable on $1" >&2; return 1; }
        sleep .3
    done
}
install_pkg() {
    local guest_name=$1 package=$2
    # Keep the maintainer script output: the upgrade names the running instances.
    install_output=$(guest "$guest_name" dpkg -i "/$package.deb" 2>&1)
    test "$(guest "$guest_name" dpkg-query -W '-f=${Version}' yggtail)" = "$(guest "$guest_name" dpkg-deb -f "/$package.deb" Version)"
}
running_hash() {
    guest "$1" sh -ec 'pid=$(systemctl show -p MainPID --value "$1"); test "$pid" -gt 0; sha256sum "/proc/$pid/exe"' _ "$unit" | cut -d ' ' -f 1
}
installed_hash() { guest "$1" sha256sum /usr/bin/yggtail | cut -d ' ' -f 1; }
status() { guest "$1" yggtail status --json --id a1b2c3; }
active() {
    local end=$((SECONDS+60))
    while ! status "$1" 2>/dev/null | jq -e --argjson expected "$serial" \
            '.state=="active" and .serial==$expected and .missed_rotation==null' >/dev/null; do
        ((SECONDS < end)) || { echo "$1 did not become active at serial $serial" >&2; return 1; }
        sleep .5
    done
}
# Prove routed application traffic and verify a fresh challenge on every attempt.
traffic() {
    local phase=$1 message="probe-$1-$RANDOM" end=$((SECONDS+60))
    until guest "$a" timeout 4 bash -ec \
            'exec 3<>"/dev/tcp/$1/40817"; printf "%s\n" "$2" >&3; read -r line <&3; [[ $line == "$2" ]]' \
            _ "$address_b" "$message" >/dev/null 2>&1; do
        ((SECONDS < end)) || { echo "No TCP echo in $phase" >&2; return 1; }
        sleep .5
    done
    echo "PASS IPv6 TCP echo: $phase"
}
admin() { "$work/yggtail" net "$@" --dir "$work/admin"; }
trust_hash() { guest "$1" sha256sum "/$state/trust.json"; }
identity() { status "$1" | jq -ce '[.self.key,.self.address,.root_fps,.serial]'; }
verify_current() {
    active "$a"; active "$b"
    test "$(identity "$a")" = "$identity_a"
    test "$(identity "$b")" = "$identity_b"
    test "$(trust_hash "$a")" = "$trust"
    test "$(trust_hash "$b")" = "$trust"
    test "$(running_hash "$a")" = "$(installed_hash "$a")"
    test "$(running_hash "$b")" = "$old_hash"
}
spawn "$a"; spawn "$b"
install_pkg "$a" old; install_pkg "$b" old
old_version=$(guest "$a" dpkg-deb -f /old.deb Version)
new_version=$(guest "$a" dpkg-deb -f /new.deb Version)
guest "$a" dpkg --compare-versions "$old_version" lt "$new_version"
echo "Debian packages: $old_version -> $new_version"
docker cp "$a:/usr/bin/yggtail" "$work/yggtail"
mkdir "$work/admin"
admin init --id a1b2c3 --base-domain upgrade.test >/dev/null
for n in "$a" "$b"; do
    key=$(guest "$n" yggtail keygen --out /tmp/join.key --json | jq -er .key)
    admin add-node --name "${n##*-}" --key "$key" >/dev/null
done
serial=$(admin verify --json | jq -er .serial)
printf '%s\n' 'test fixture passphrase' > "$work/pass"
for n in "$a" "$b"; do
    admin invite --name "${n##*-}" --passphrase-file "$work/pass" --out "$work/${n##*-}.invite" >/dev/null 2>&1
    docker exec -i "$n" sh -c 'cat > /tmp/node.invite' < "$work/${n##*-}.invite"
    docker exec -i "$n" sh -c 'cat > /tmp/pass' < "$work/pass"
    guest "$n" mkdir -p "/$config"
    guest "$n" sh -c 'echo "$2" > "$1"' _ "/$config/config.hjson" \
        '{"log_level":"debug","firewall":"none","dns":{"enabled":false},"multicast":{"enabled":false},"nat":{"upnp":false}}'
    guest "$n" yggtail join /tmp/node.invite --key-file /tmp/join.key --passphrase-file /tmp/pass
    guest "$n" rm /tmp/join.key /tmp/node.invite /tmp/pass
    # join prints the start command; yggtail never manages services.
    guest "$n" systemctl enable --now "$unit"
    guest "$n" systemctl is-enabled --quiet "$unit"
    active "$n"
done
underlay_b=$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$b")
guest "$a" yggtail connect --id a1b2c3 "quic://$underlay_b:23235"
address_b=$(status "$b" | jq -er .self.address)
docker exec -d "$b" systemd-socket-activate --accept --inetd --listen="[$address_b]:40817" /bin/cat
old_hash=$(installed_hash "$a")
test "$(running_hash "$a")" = "$old_hash"
baseline_a=$(identity "$a"); baseline_b=$(identity "$b")
traffic baseline
install_pkg "$a" new
# The upgrade restarts nothing and tells the admin which instances to restart.
grep -F "systemctl restart yggtail@a1b2c3" <<<"$install_output" >/dev/null
echo "PASS upgrade named the instance to restart"
new_hash=$(installed_hash "$a")
test "$new_hash" != "$old_hash"
if [[ $(running_hash "$a") == "$old_hash" ]]; then
    echo "Package upgraded on disk; running instance still uses previous executable until restart"
fi
guest "$a" systemctl restart "$unit"
active "$a"
test "$(running_hash "$a")" = "$new_hash"
test "$(running_hash "$b")" = "$old_hash"
test "$(identity "$a")" = "$baseline_a"
test "$(identity "$b")" = "$baseline_b"
if [[ $mode == --link-version-change ]]; then
    guest "$a" yggtail connect --id a1b2c3 "quic://$underlay_b:23235" || true
    end=$((SECONDS+45))
    until guest "$a" journalctl -u "$unit" --no-pager | grep -F 'incompatible version' >/dev/null; do
        ((SECONDS < end)) || { echo "Missing version rejection" >&2; exit 1; }
        sleep .5
    done
    install_pkg "$b" new
    guest "$b" systemctl restart "$unit"
    active "$b"
    test "$(running_hash "$b")" = "$new_hash"
    test "$(identity "$b")" = "$baseline_b"
    traffic both-upgraded
    echo "PASS mixed link versions refused and both upgraded nodes reconnected"
    exit 0
fi
traffic mixed-versions
# Rotate trust over the mixed network. Back up the resulting state, including the enabled unit.
old_root=$(jq -er '.sigs[0].key' "$work/admin/network.signed")
new_root=$("$work/yggtail" keygen --out "$work/new-root.key" --json | jq -er .key)
admin root add "$new_root" >/dev/null
admin sign >/dev/null
publish() {
    serial=$(admin verify --json | jq -er .serial)
    docker exec -i "$a" sh -c 'cat > /tmp/update.signed' < "$work/admin/network.signed"
    guest "$a" yggtail net publish --local /tmp/update.signed
    active "$a"; active "$b"
}
publish
admin root remove "$old_root" >/dev/null
admin sign --root-key-file "$work/new-root.key" >/dev/null
publish
guest "$a" cat "/$state/trust.json" | jq -e --arg k "$new_root" '.root_keys==[$k]' >/dev/null
identity_a=$(identity "$a"); identity_b=$(identity "$b"); trust=$(trust_hash "$a")
verify_current
guest "$a" systemctl stop "$unit"
docker exec "$a" tar -C / -cpf - "$config" "$state" "$enabled" > "$work/backup.tar"
install_pkg "$a" old
guest "$a" systemctl start "$unit"
verify_current
test "$(running_hash "$a")" = "$old_hash"
traffic downgraded
# Replace the disposable machine and recover in a clean installation, without join or bootstrap.
docker rm -f "$a" >/dev/null
spawn "$a"
install_pkg "$a" new
guest "$a" test ! -e "/$state/node.key"
guest "$a" test ! -e "/$enabled"
docker exec -i "$a" tar -C / -xpf - < "$work/backup.tar"
guest "$a" systemctl daemon-reload
guest "$a" systemctl is-enabled --quiet "$unit"
docker restart "$a" >/dev/null
ready "$a"
verify_current
test "$(running_hash "$a")" = "$new_hash"
traffic restored-after-boot
echo "PASS restored key, IPv6 address, rotated roots and manifest serial $serial; service started on boot"
# Removing the package stops and disables every instance and keeps the state.
guest "$a" dpkg -r yggtail >/dev/null
if guest "$a" sh -c 'grep -qx yggtail /proc/[0-9]*/comm'; then echo "yggtail still running after removal" >&2; exit 1; fi
guest "$a" test ! -L "/$enabled"
guest "$a" test -e "/$state/node.key"
guest "$a" test -e "/$config/config.hjson"
echo "PASS package removal stopped and disabled the instance, state kept"
# Purging removes the configuration, the node keys and the group (as Debian does).
guest "$a" apt-get purge -y yggtail >/dev/null
guest "$a" test ! -e /etc/yggtail
guest "$a" test ! -e /var/lib/yggtail
if guest "$a" getent group yggtail >/dev/null; then echo "yggtail group left after purge" >&2; exit 1; fi
echo "PASS purge removed /etc/yggtail, /var/lib/yggtail and the group"
