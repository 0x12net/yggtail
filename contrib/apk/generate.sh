#!/bin/sh
# Build an Alpine package. Run at the repository root on Alpine with abuild
# (apk add abuild) as root; Go is needed unless YGGTAIL_BIN names a prebuilt
# static binary for PKGARCH. PKGARCH selects the Alpine architecture.
# Signing: abuild uses PACKAGER_PRIVKEY from abuild.conf if set; otherwise a
# throwaway key signs the package and is discarded: there is no long-term key,
# so its public half is not shipped as if it were trusted. The trust anchor is
# the line of the .apk in SHA256SUMS next to it; install with --allow-untrusted
# after `sha256sum -c`.
set -eu
arch=${PKGARCH:-x86_64}
version=$(sh contrib/semver/version.sh --bare)
test -n "$version"
# Alpine versions cannot carry git describe suffixes: 0.5.15-49-gabc → 0.5.15_git49.
case "$version" in
    *-*-g*) pkgver="${version%%-*}_git$(echo "$version" | cut -d- -f2)" ;;
    *) pkgver=$version ;;
esac
export CGO_ENABLED=0 GOOS=linux
case "$arch" in
    x86_64) GOARCH=amd64 ;;
    x86) GOARCH=386 ;;
    aarch64) GOARCH=arm64 ;;
    armv7) GOARCH=arm; export GOARM=7 ;;
    armhf) GOARCH=arm; export GOARM=6 ;;
    riscv64|ppc64le|s390x) GOARCH=$arch ;;
    *) echo "Unsupported Alpine architecture: $arch" >&2; exit 1 ;;
esac
export GOARCH

repo=$(pwd)
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
if [ -n "${YGGTAIL_BIN:-}" ]; then
    cp "$YGGTAIL_BIN" "$stage/yggtail"
else
    go build -trimpath -ldflags "-X github.com/yggdrasil-network/yggdrasil-go/src/version.buildName=yggtail -X github.com/yggdrasil-network/yggdrasil-go/src/version.buildVersion=$version" -o "$stage/yggtail" ./cmd/yggtail
fi
cp contrib/openrc/yggtail "$stage/yggtail.initd"
cp src/yt/config/default.hjson "$stage/config.example.hjson"
cp LICENSE "$stage/LICENSE"
cp NOTICE "$stage/NOTICE"
cp src/ironwood/LICENSE "$stage/LICENSE.ironwood"
cat > "$stage/yggtail.pre-install" <<'PREINSTALL'
#!/bin/sh
addgroup -S yggtail 2>/dev/null
exit 0
PREINSTALL
# On removal no instance keeps running a deleted binary; configuration and
# state stay, as do the admin's /etc/init.d/yggtail.<id> links.
cat > "$stage/yggtail.pre-deinstall" <<'PREDEINSTALL'
#!/bin/sh
for service in /etc/init.d/yggtail.*; do
    [ -e "$service" ] || [ -L "$service" ] || continue
    name=${service##*/}
    rc-service "$name" stop 2>/dev/null
    rc-update -a del "$name" 2>/dev/null
done
exit 0
PREDEINSTALL
cat > "$stage/APKBUILD" <<APKBUILD
# yggtail $version
pkgname=yggtail
pkgver=$pkgver
pkgrel=0
pkgdesc="Isolated peer-to-peer IPv6 network based on Yggdrasil"
url="https://github.com/0x12net/yggtail"
arch="$arch"
license="LGPL-3.0-only WITH LGPL-3.0-linking-exception AND MPL-2.0"
depends="nftables"
install="\$pkgname.pre-install \$pkgname.pre-deinstall"
options="!check !strip !tracedeps"
source="yggtail yggtail.initd config.example.hjson LICENSE NOTICE LICENSE.ironwood"

package() {
	install -Dm755 "\$srcdir"/yggtail "\$pkgdir"/usr/bin/yggtail
	install -Dm755 "\$srcdir"/yggtail.initd "\$pkgdir"/etc/init.d/yggtail
	install -Dm644 "\$srcdir"/config.example.hjson "\$pkgdir"/usr/share/doc/yggtail/config.example.hjson
	install -Dm644 "\$srcdir"/LICENSE "\$pkgdir"/usr/share/licenses/yggtail/LICENSE
	install -Dm644 "\$srcdir"/NOTICE "\$pkgdir"/usr/share/licenses/yggtail/NOTICE
	install -Dm644 "\$srcdir"/LICENSE.ironwood "\$pkgdir"/usr/share/licenses/yggtail/LICENSE.ironwood
	install -d -m755 "\$pkgdir"/etc/yggtail
	install -d -m700 "\$pkgdir"/var/lib/yggtail
}
APKBUILD

export HOME="$stage/home"
# Names the package maintainer and the generated key, as Maintainer in the deb.
export PACKAGER=${PACKAGER:-"yggtail maintainers <0x12net@users.noreply.github.com>"}
mkdir -p "$HOME/.abuild"
if ! grep -qs '^PACKAGER_PRIVKEY=' /etc/abuild.conf "$HOME/.abuild/abuild.conf"; then
    abuild-keygen -a -n -q
    # abuild indexes the package and must trust the key (root only, no doas).
    cp "$HOME/.abuild/"*.rsa.pub /etc/apk/keys/
fi
cd "$stage"
abuild -F checksum
CARCH=$arch abuild -F -P "$stage/out" -d
find "$stage/out" -name '*.apk' -exec cp {} "$repo/" \;
cd "$repo"
for apk in yggtail-*.apk; do
    { grep -v -F "  $apk" SHA256SUMS 2>/dev/null || true; sha256sum "$apk"; } > "$stage/SHA256SUMS"
    cp "$stage/SHA256SUMS" SHA256SUMS
done
ls "$repo"/yggtail-*.apk
