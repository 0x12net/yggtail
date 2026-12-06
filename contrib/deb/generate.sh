#!/bin/sh
# Run at the repository root. PKGARCH selects the Debian architecture.
set -eu
arch=${PKGARCH:-amd64}
version=$(sh contrib/semver/version.sh --bare)
test -n "$version"
export CGO_ENABLED=0 GOOS=linux
case "$arch" in
    amd64|arm64|mips) GOARCH=$arch ;;
    i386) GOARCH=386 ;;
    mipsel) GOARCH=mipsle ;;
    armhf) GOARCH=arm; export GOARM=7 ;;
    armel) GOARCH=arm; export GOARM=5 ;;
    *) echo "Unsupported Debian architecture: $arch" >&2; exit 1 ;;
esac
export GOARCH

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
chmod 0755 "$stage"
install -d "$stage/DEBIAN" "$stage/usr/bin" "$stage/usr/share/doc/yggtail" \
    "$stage/lib/systemd/system" "$stage/etc/yggtail"
install -d -m 0700 "$stage/var/lib/yggtail"
go build -trimpath -o "$stage/usr/bin/yggtail" ./cmd/yggtail
install -m 0644 contrib/systemd/yggtail@.service "$stage/lib/systemd/system/"
install -m 0644 src/yt/config/default.hjson "$stage/usr/share/doc/yggtail/config.example.hjson"
install -m 0644 LICENSE "$stage/usr/share/doc/yggtail/copyright"
cat > "$stage/DEBIAN/control" <<CONTROL
Package: yggtail
Version: $version
Section: net
Priority: optional
Architecture: $arch
Depends: passwd, kmod
Recommends: nftables
Maintainer: yggtail maintainers <0x12net@users.noreply.github.com>
Description: Isolated peer-to-peer IPv6 network based on Yggdrasil
CONTROL
cat > "$stage/DEBIAN/postinst" <<'POSTINST'
#!/bin/sh
set -eu
groupadd --system --force yggtail
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
fi
POSTINST
chmod 0755 "$stage/DEBIAN/postinst"
# On removal (not upgrade) no systemd instance keeps running a deleted binary;
# the configuration and state under /etc/yggtail and /var/lib/yggtail stay.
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
POSTRM
chmod 0755 "$stage/DEBIAN/postrm"
dpkg-deb --root-owner-group --build "$stage" "yggtail-$version-$arch.deb"
