#!/bin/sh
# Run at the repository root. PKGARCH selects the Debian architecture (amd64
# or arm64). Writes yggtail-<version>-<arch>.deb and its line in SHA256SUMS.
set -eu
arch=${PKGARCH:-amd64}
version=$(sh contrib/semver/version.sh --bare)
test -n "$version"
export CGO_ENABLED=0 GOOS=linux
case "$arch" in
    amd64|arm64) GOARCH=$arch ;;
    *) echo "Unsupported Debian architecture: $arch" >&2; exit 1 ;;
esac
export GOARCH

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
chmod 0755 "$stage"
install -d "$stage/DEBIAN" "$stage/usr/bin" "$stage/usr/share/doc/yggtail" \
    "$stage/lib/systemd/system" "$stage/etc/yggtail"
install -d -m 0700 "$stage/var/lib/yggtail"
go build -trimpath -ldflags "-X github.com/yggdrasil-network/yggdrasil-go/src/version.buildName=yggtail -X github.com/yggdrasil-network/yggdrasil-go/src/version.buildVersion=$version" -o "$stage/usr/bin/yggtail" ./cmd/yggtail
install -m 0644 contrib/systemd/yggtail@.service "$stage/lib/systemd/system/"
install -m 0644 src/yt/config/default.hjson "$stage/usr/share/doc/yggtail/config.example.hjson"
{ cat LICENSE; printf '\n'; cat NOTICE; } >"$stage/usr/share/doc/yggtail/copyright"
chmod 0644 "$stage/usr/share/doc/yggtail/copyright"
install -m 0644 NOTICE "$stage/usr/share/doc/yggtail/NOTICE"
install -m 0644 src/ironwood/LICENSE "$stage/usr/share/doc/yggtail/LICENSE.ironwood"
cat > "$stage/DEBIAN/control" <<CONTROL
Package: yggtail
Version: $version
Section: net
Priority: optional
Architecture: $arch
Depends: passwd, kmod, nftables
Maintainer: yggtail maintainers <0x12net@users.noreply.github.com>
Description: Isolated peer-to-peer IPv6 network based on Yggdrasil
CONTROL
# An upgrade does not restart anything (a restart interrupts the node's links):
# postinst names the running instances so the admin restarts them, in the order
# of docs/usage.md. Instance names come from systemd: no globbing, valid names
# only.
cat > "$stage/DEBIAN/postinst" <<'POSTINST'
#!/bin/sh
set -eu
groupadd --system --force yggtail
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    if [ "${1:-}" = configure ] && [ -n "${2:-}" ]; then
        running=
        set -f
        IFS='
'
        for unit in $(systemctl list-units --plain --no-legend --state=active 'yggtail@*.service' | awk '{print $1}'); do
            case $unit in yggtail@*.service) ;; *) continue ;; esac
            case $unit in *[!A-Za-z0-9:_.@\\-]*) continue ;; esac
            running="$running ${unit%.service}"
        done
        if [ -n "$running" ]; then
            echo "yggtail: upgraded from $2; running instances keep the previous version until restarted:" >&2
            echo "  systemctl restart$running" >&2
        fi
    fi
fi
POSTINST
chmod 0755 "$stage/DEBIAN/postinst"
# On removal (not upgrade) no systemd instance keeps running a deleted binary;
# the configuration and state under /etc/yggtail and /var/lib/yggtail stay
# until purge, which deletes them (node keys included) and the yggtail group,
# as Debian policy expects of purge.
# Names come from systemd and from symlinks an admin may have made: split on
# newlines only, no globbing, and only valid instance names are used.
cat > "$stage/DEBIAN/prerm" <<'PRERM'
#!/bin/sh
set -eu
if [ "$1" = remove ] && [ -d /run/systemd/system ]; then
    set -f
    IFS='
'
    for unit in $(systemctl list-units --all --plain --no-legend 'yggtail@*.service' | awk '{print $1}') \
        $(find /etc/systemd/system -mindepth 2 -maxdepth 2 -name 'yggtail@*.service' -printf '%f\n' 2>/dev/null); do
        case $unit in yggtail@*.service) ;; *) continue ;; esac
        case $unit in *[!A-Za-z0-9:_.@\\-]*) continue ;; esac
        systemctl disable --now "$unit" || true
    done
fi
PRERM
chmod 0755 "$stage/DEBIAN/prerm"
cat > "$stage/DEBIAN/postrm" <<'POSTRM'
#!/bin/sh
set -eu
case "$1" in
    remove|purge)
        if [ -d /run/systemd/system ]; then systemctl daemon-reload || true; fi ;;
esac
if [ "$1" = purge ]; then
    rm -rf --one-file-system /etc/yggtail /var/lib/yggtail
    if getent group yggtail >/dev/null; then groupdel yggtail || true; fi
fi
POSTRM
chmod 0755 "$stage/DEBIAN/postrm"
deb="yggtail-$version-$arch.deb"
dpkg-deb --root-owner-group --build "$stage" "$deb"
# Checksums are the trust anchor of the downloads: there is no signing key.
{ grep -v -F "  $deb" SHA256SUMS 2>/dev/null || true; sha256sum "$deb"; } > "$stage/SHA256SUMS"
cp "$stage/SHA256SUMS" SHA256SUMS
