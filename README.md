# yggtail

yggtail runs a private IPv6 mesh on Linux. Each instance pins the root keys of one network. A signed manifest identifies its members. Build the combined daemon and CLI with `go build ./cmd/yggtail`.

## Joining a Linux node

Every node joins with an invite file, including the first node of a network. See [docs/usage.md](docs/usage.md) for the full command reference.

On the admin machine:

```sh
yggtail net init --base-domain mesh.home          # root.key, network.hjson, admin.hjson
yggtail net add-node --name gateway --generate-key --address 203.0.113.5
                                                   # signs; the key goes to keys/gateway.key,
                                                   # pinned addresses to admin.hjson
yggtail net invite --name gateway                  # asks for a passphrase twice, writes gateway.invite
```

Copy `gateway.invite` to the node and send the passphrase (at least 8 characters) over a different channel. On the node, run `yggtail join gateway.invite`; it asks for the passphrase on the terminal, or reads it from `--passphrase-file`. `yggtail join - < gateway.invite` reads the file from stdin. The invite carries the signed manifest, so the node starts `active`.

A node whose private key must never leave it runs `yggtail keygen --out node.key` and sends the printed public key to the admin, who runs `yggtail net add-node --name nas --key <public-key>` and `yggtail net invite --name nas`. The node joins with `yggtail join nas.invite --key node.key`.

`net add-node` only edits and signs the manifest; `net invite --name N` writes the invite for any node in `network.signed`, and re-issues a lost one. Invites take their bootstrap addresses from `--bootstrap` or from `bootstrap` in `admin.hjson`, which `net init` creates with comments and an empty list, for example `bootstrap: ["quic://gateway.example.net:23235"]`. `net add-node --address A` records where a reachable node can be dialed: a host means quic and tls on the network's default port, `host:port` means both on that port, and a `quic://` or `tls://` URI means exactly that. Each URI is pinned to the node's key with `?key=` and added to `bootstrap` in `admin.hjson`; every other node's invite lists it, the node's own invite does not. `net remove-node` also deletes `keys/<name>.key` and the `bootstrap` entries pinned to the removed key.

Adding a node needs no `net publish`: the joining node carries the manifest that lists it, and before linking it pushes that manifest to a bootstrap node whose key its invite pins (`?key=`, as written by `--address`). The push uses the node's `quic` and `tls` ports with a separate TLS protocol, never becomes a link, and is accepted only with a valid root signature. From there gossip spreads it. If the invite has no pinned bootstrap address, publish as for other changes. After removals and other edits, run `yggtail net publish` on the admin machine: it pushes `network.signed` over the same protocol to every member pinned in `admin.hjson` (or to the `--to URI?key=<hex>` destinations), skips URIs without `?key=`, prints each member's verdict and exits with 0 if at least one member accepted it or already had it, 3 otherwise. The admin machine does not need to be a node. On a machine that runs a node, `yggtail net publish --local [--wait]` hands the manifest to that node through its admin socket instead.

Before using `network.signed`, `net invite` and `net publish` verify it (signed by its own root keys, valid, the network id of `network.hjson`) and refuse while `network.hjson` has edits that are not signed yet; run `yggtail net sign`, or pass `--force` to use the last signed manifest on purpose. Comments and formatting do not count as edits, and `net publish` with a file other than `./network.signed` skips the comparison.

## Running the service

yggtail never enables, starts, stops or removes services. `join` only prints the start commands for the init system it detects; run them yourself. For a network with the id `a1b2c3`:

- **systemd** (deb package): start and enable with `systemctl enable --now yggtail@a1b2c3`, restart with `systemctl restart yggtail@a1b2c3`, stop and disable with `systemctl disable --now yggtail@a1b2c3`.
- **OpenRC** (Alpine package: `apk add ./yggtail-<version>.apk`, trusting the `.rsa.pub` shipped with it): create the service link with `ln -s /etc/init.d/yggtail /etc/init.d/yggtail.a1b2c3`, then `rc-update add yggtail.a1b2c3 default` and `rc-service yggtail.a1b2c3 start`. Stop with `rc-service yggtail.a1b2c3 stop`; to remove, also run `rc-update del yggtail.a1b2c3` and `rm /etc/init.d/yggtail.a1b2c3`.
- **BusyBox init** (copy `contrib/busybox-init/S42yggtail` to `/etc/init.d/` and create the `yggtail` group): `/etc/init.d/S42yggtail start`, `restart` and `stop` act on every joined network. Without the script, run `yggtail run --id a1b2c3` under your own supervisor.

To leave a network or remove an instance, stop and disable its service as above, then delete `/var/lib/yggtail/a1b2c3/` and `/etc/yggtail/a1b2c3/`. Ask the admin to run `yggtail net remove-node`; until then the stopped node is only offline.

## Rotating a root key

1. On the admin machine, run `yggtail keygen --out next-root.key`. Record its public key and fingerprint.
2. Run `yggtail net root add <new-public-key>`, then `yggtail net sign --root-key root.key`. The old root now authorizes both keys.
3. Run `yggtail net publish`. Verify that each node reports the new serial and both fingerprints in `yggtail status`. Give offline nodes time to receive this intermediate manifest.
4. On the admin machine, run `yggtail net root remove <old-public-key>` and `yggtail net sign --root-key next-root.key`. Publish the resulting envelope. Keep using the new key for subsequent signatures.
5. For a node that missed the intermediate manifest, verify the new public key out of band, stop that instance, run `yggtail trust reset --id <id> --root <new-public-key>`, and start it again.

## Updating or restoring a Debian node

For a systemd instance such as `a1b2c3`, record the node address, public key, manifest serial and trusted root fingerprints from `yggtail status --id a1b2c3 --json`. For a consistent backup, stop `yggtail@a1b2c3` and archive both `/etc/yggtail/a1b2c3` and `/var/lib/yggtail/a1b2c3` with their ownership and permissions. Protect the archive as a private key. Start the instance again if you are only taking a backup.

Install the new package with `dpkg -i ./<package>.deb`, then run `systemctl restart yggtail@a1b2c3` for each instance being updated. Package installation reloads systemd unit definitions. The restart loads the new executable. Verify the node's identity, trust and connectivity to a peer still running the previous version before updating that peer.

To roll back between compatible versions, install the previous package, restart the instance and verify its current manifest and roots. To recover an instance onto an empty installation, restore both directories from the same backup with the service stopped, then run `systemctl enable --now yggtail@a1b2c3`. Keep the original instance offline while the restored copy uses its identity. Compare the restored serial and root fingerprints with the network administrator's current values. Follow the root rotation procedure above for backups that missed a trust transition.

## Service sandbox

The daemon runs as root, but the service files restrict it to the two capabilities it needs: `CAP_NET_ADMIN` for the tun interface, routes, nftables and conntrack, and `CAP_NET_BIND_SERVICE` for the resolver on port 53. The `nft` and `resolvectl` processes it starts inherit the same limits.

- systemd (`yggtail@<id>`): no new privileges, a read-only file system except `/var/lib/yggtail`, `/run/yggtail` and `/etc/resolv.conf`, no devices except `/dev/net/tun` (and pseudo devices such as `/dev/null`), no access to home directories, a private `/tmp`, protected kernel tunables, modules, logs and control groups, only `AF_UNIX`, `AF_INET`, `AF_INET6` and `AF_NETLINK` sockets, and the `@system-service` system call filter. Run `systemd-analyze security yggtail@a1b2c3` to review the result. `ExecStopPost` runs `yggtail dns restore --id <id>`, so a node that owned `/etc/resolv.conf` gives it back even after a crash.
- OpenRC (`yggtail.<id>`): every other capability is dropped from the bounding set and `no_new_privs` is set. `stop` runs `yggtail dns restore --id <id>`.
- BusyBox init (`S42yggtail`): unsandboxed. The daemon runs as root with full privileges. `stop` runs `yggtail dns restore --id <id>` for each instance.

In Docker, grant only what the daemon needs and pass the tun device. `--network host` places the tun interface on the host; without it the network is reachable only from inside the container. The image's entrypoint is `yggtail`, so the arguments after the image name are the command.

```sh
docker run --network host --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_BIND_SERVICE \
  --security-opt no-new-privileges --device /dev/net/tun \
  -v /var/lib/yggtail:/var/lib/yggtail -v /etc/yggtail:/etc/yggtail <image> run --id a1b2c3
```

## DNS for a yggtail instance

Each instance runs a resolver on its node address. It answers `<name>.<base_domain>`, `*.<name>.<base_domain>`, the `domains` of the manifest and reverse lookups of network addresses. An exact entry such as `git.example.com` matches only itself; a wildcard such as `*.media.home` matches names below `media.home`, not `media.home` itself. Regular expressions are not supported, and `net sign` rejects entries starting with `re:`. Other names are forwarded to the upstream servers: `dns.nameservers` from the local config if it is not empty, otherwise `network.nameservers` from the manifest. Without upstream servers, forwarded queries fail with SERVFAIL. The resolver answers only its own machine.

`dns.system` decides how the machine's DNS reaches the resolver:

- `"resolved"` (the default) registers the base domain, the `domains` entries and the two reverse zones of the network in systemd-resolved. Only those names go to the node; the rest of the machine's DNS does not depend on it. There is no `all` mode that routes every name through systemd-resolved to the node; use `"resolv.conf"` for that. Inspect the routes with `resolvectl domain yggtail-a1b2c3`.
- `"resolv.conf"` takes over `/etc/resolv.conf`, so all DNS of the machine goes through the node with no fallback. The original is kept in `/var/lib/yggtail/<id>/resolv.conf.orig` and restored when the node stops. The node takes the file back within 30 seconds if a DHCP client or NetworkManager rewrites it. It refuses to take over a symlink, a file owned by another network, a resolver that is not on port 53, or a configuration without upstream servers. After a crash, run `yggtail dns restore --id a1b2c3`; the systemd unit and the init scripts do this after every stop.
- `"off"` leaves the machine's DNS alone. `yggtail join` writes this value when systemd-resolved is missing.

With `"off"`, take the resolver address from `yggtail status --id a1b2c3`. To keep external names working while the node is down, write `/etc/resolv.conf` with a fallback server.

```text
nameserver fda1:b2c3:0abc::1234
nameserver 192.168.1.1
options timeout:1 attempts:1
```

With dnsmasq or Unbound in front, route the network's names to the resolver. For example, for network `a1b2c3`, the base domain `test.lab` and a resolver listening at `fda1:b2c3:0abc::1234` on port 5353 (`dns.listen: "auto:5353"`), use the following dnsmasq rules.

```ini
server=/test.lab/fda1:b2c3:0abc::1234#5353
server=/0.3.c.2.b.1.a.d.f.ip6.arpa/fda1:b2c3:0abc::1234#5353
server=/1.3.c.2.b.1.a.d.f.ip6.arpa/fda1:b2c3:0abc::1234#5353
```

For Unbound, configure forward zones. Unbound answers private reverse zones locally by default, so let `d.f.ip6.arpa` through.

```text
server:
    local-zone: "d.f.ip6.arpa." nodefault
    domain-insecure: "test.lab."
    domain-insecure: "d.f.ip6.arpa."
forward-zone:
    name: "test.lab."
    forward-addr: fda1:b2c3:0abc::1234@5353
forward-zone:
    name: "0.3.c.2.b.1.a.d.f.ip6.arpa."
    forward-addr: fda1:b2c3:0abc::1234@5353
forward-zone:
    name: "1.3.c.2.b.1.a.d.f.ip6.arpa."
    forward-addr: fda1:b2c3:0abc::1234@5353
```

Add a rule for each exact name and each wildcard suffix of `domains`. Use the actual address, port, network id and domains of your instance.

## Connectivity behind NAT

Give new members at least one reachable bootstrap URI, or place them on a shared LAN for encrypted multicast discovery. Run `yggtail nodes` to inspect membership and `yggtail peers` to inspect direct links.

With QUIC listeners, neighbors report the UDP endpoints they observe. Two independent observers are required to classify a mapping. The node can request UDP and TCP port mappings from a compatible gateway when `nat.upnp` is enabled. With `nat.hole_punching` enabled, members can attempt a direct QUIC connection through compatible mappings. Traffic can continue through other members while a direct connection is unavailable.

For established yggtail QUIC links the keepalive interval is one second and the negotiated idle timeout is at most four seconds, subject to the QUIC probe timeout floor. This lets a standby relay notice a silent neighbor even while application traffic uses another route. An idle link generates keepalive traffic. Application recovery also depends on route convergence and the next retransmission by the application’s transport.

## Sharing port 443 with a website

yggtail does not support WebSocket links. Links use `quic` and `tls` only. To share TCP port 443 with a web server, configure the reverse proxy to route the TLS stream by SNI without terminating it. TLS then ends on the node, so the link handshake stays bound to the node's own TLS session.

With nginx, use the `stream` module with `ssl_preread`:

```nginx
stream {
  map $ssl_preread_server_name $backend {
    vpn.example.com  127.0.0.1:8443;
    default          127.0.0.1:4443;
  }
  server {
    listen 443;
    ssl_preread on;
    proxy_pass $backend;
  }
}
```

The `default` backend is the website, which must listen on `127.0.0.1:4443` instead of 443. With HAProxy, use a TCP frontend:

```text
frontend tls443
  mode tcp
  bind :443
  tcp-request inspect-delay 5s
  tcp-request content accept if { req.ssl_hello_type 1 }
  use_backend yggtail if { req.ssl_sni -i vpn.example.com }
  default_backend website
backend yggtail
  mode tcp
  server node 127.0.0.1:8443
```

In the node config, set `listen: ["tls://127.0.0.1:8443"]` and `advertise: ["tls://vpn.example.com:443"]`. The advertised host must be a DNS name, because dialers send it as the SNI. QUIC cannot pass through the proxy. Forward its UDP port directly or leave it unadvertised. Links accepted through the proxy report the proxy's address as their remote address.

## Upstream Yggdrasil

[![Build status](https://github.com/yggdrasil-network/yggdrasil-go/actions/workflows/ci.yml/badge.svg)](https://github.com/yggdrasil-network/yggdrasil-go/actions/workflows/ci.yml)

## Introduction

Yggdrasil is an early-stage implementation of a fully end-to-end encrypted IPv6
network. It is lightweight, self-arranging, supported on multiple platforms and
allows pretty much any IPv6-capable application to communicate securely with
other Yggdrasil nodes. Yggdrasil does not require you to have IPv6 Internet
connectivity - it also works over IPv4.

## Supported Platforms

Yggdrasil works on a number of platforms, including Linux, macOS, Ubiquiti
EdgeRouter, VyOS, Windows, FreeBSD, OpenBSD and OpenWrt.

Please see our [Installation](https://yggdrasil-network.github.io/installation.html)
page for more information. You may also find other platform-specific wrappers, scripts
or tools in the `contrib` folder.

## Building

If you want to build from source, as opposed to installing one of the pre-built
packages:

1. Install [Go](https://golang.org)
2. Clone this repository
2. Run `./build`

Note that you can cross-compile for other platforms and architectures by
specifying the `GOOS` and `GOARCH` environment variables, e.g. `GOOS=windows
./build` or `GOOS=linux GOARCH=mipsle ./build`.

## Running

### Generate configuration

To generate static configuration, either generate a HJSON file (human-friendly,
complete with comments):

```
./yggdrasil -genconf > /path/to/yggdrasil.conf
```

... or generate a plain JSON file (which is easy to manipulate
programmatically):

```
./yggdrasil -genconf -json > /path/to/yggdrasil.conf
```

You will need to edit the `yggdrasil.conf` file to add or remove peers, modify
other configuration such as listen addresses or multicast addresses, etc.

### Run Yggdrasil

To run with the generated static configuration:

```
./yggdrasil -useconffile /path/to/yggdrasil.conf
```

To run in auto-configuration mode (which will use sane defaults and random keys
at each startup, instead of using a static configuration file):

```
./yggdrasil -autoconf
```

You will likely need to run Yggdrasil as a privileged user or under `sudo`,
unless you have permission to create TUN/TAP adapters. On Linux this can be done
by giving the Yggdrasil binary the `CAP_NET_ADMIN` capability.

## Documentation

Documentation is available [on our website](https://yggdrasil-network.github.io).

- [Installing Yggdrasil](https://yggdrasil-network.github.io/installation.html)
- [Configuring Yggdrasil](https://yggdrasil-network.github.io/configuration.html)
- [Frequently asked questions](https://yggdrasil-network.github.io/faq.html)
- [Version changelog](CHANGELOG.md)

## Communities

A number of IRC communities exist, including the `#yggdrasil` IRC channel on [libera.chat](https://libera.chat) and various others on [Yggdrasil-internal IRC networks](https://yggdrasil-network.github.io/services.html#irc).

## License

This code is released under the terms of the LGPLv3, but with an added exception
that was shamelessly taken from [godeb](https://github.com/niemeyer/godeb).
Under certain circumstances, this exception permits distribution of binaries
that are (statically or dynamically) linked with this code, without requiring
the distribution of Minimal Corresponding Source or Minimal Application Code.
For more details, see: [LICENSE](LICENSE).
