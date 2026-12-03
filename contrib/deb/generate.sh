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
dpkg-deb --root-owner-group --build "$stage" "yggtail-$version-$arch.deb"
