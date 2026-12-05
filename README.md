# yggtail

yggtail runs a private IPv6 mesh on Linux. Each instance pins the root keys of one network. A signed manifest identifies its members. Build the combined daemon and CLI with `go build ./cmd/yggtail`.

## Joining a Linux node

On the admin machine, create a network with `yggtail net init --base-domain mesh.home`. For its first member, generate a key on the node with `yggtail keygen --out node.key`, register the printed public key with `yggtail net add-node --name gateway --key <public-key>`, then transfer `network.signed` to the node and run `yggtail join --manifest network.signed --key node.key`.

For another member, use either invitation mode.

- To keep the private key on the new machine, issue `yggtail net invite --bootstrap <gateway-uri>`. Run `yggtail join <invite>` on the machine, add its printed public key on the admin machine, and publish the updated manifest.
- To pre-register an identity, run `yggtail net add-node --name laptop --generate-key --bootstrap <gateway-uri> --passphrase-file secret.txt`. Transfer the resulting invite privately and enter `yggtail join <invite>` on the laptop. It prompts for the passphrase. Supply `--passphrase-file` for unattended joins. A generated, unencrypted invitation carries the node's private key in reversible form.

An optional `admin.hjson` in the admin working directory supplies default bootstrap addresses, for example `{bootstrap:["quic://gateway.example.net:23235"]}`. After a membership change, copy `network.signed` to an active member and run `yggtail net publish network.signed --wait`. An invited member becomes active once it receives a signed manifest containing its public key.

## Rotating a root key

1. On the admin machine, run `yggtail keygen --out next-root.key`. Record its public key and fingerprint.
2. Run `yggtail net root add <new-public-key>`, then `yggtail net sign --root-key root.key`. The old root now authorizes both keys.
3. Transfer only `network.signed` to a member and run `yggtail net publish network.signed` there. Verify that each node reports the new serial and both fingerprints in `yggtail status`. Give offline nodes time to receive this intermediate manifest.
4. On the admin machine, run `yggtail net root remove <old-public-key>` and `yggtail net sign --root-key next-root.key`. Publish the resulting envelope. Keep using the new key for subsequent signatures.
5. For a node that missed the intermediate manifest, verify the new public key out of band, stop that instance, run `yggtail trust reset --id <id> --root <new-public-key>`, and start it again.

## Updating or restoring a Debian node

For a systemd instance such as `a1b2c3`, record the node address, public key, manifest serial and trusted root fingerprints from `yggtail status --id a1b2c3 --json`. For a consistent backup, stop `yggtail@a1b2c3` and archive both `/etc/yggtail/a1b2c3` and `/var/lib/yggtail/a1b2c3` with their ownership and permissions. Protect the archive as a private key. Start the instance again if you are only taking a backup.

Install the new package with `dpkg -i ./<package>.deb`, then run `systemctl restart yggtail@a1b2c3` for each instance being updated. Package installation reloads systemd unit definitions. The restart loads the new executable. Verify the node's identity, trust and connectivity to a peer still running the previous version before updating that peer.

To roll back between compatible versions, install the previous package, restart the instance and verify its current manifest and roots. To recover an instance onto an empty installation, restore both directories from the same backup with the service stopped, then run `systemctl enable --now yggtail@a1b2c3`. Keep the original instance offline while the restored copy uses its identity. Compare the restored serial and root fingerprints with the network administrator's current values. Follow the root rotation procedure above for backups that missed a trust transition.

## DNS for a yggtail instance

The default `domains` mode routes the network's base domain, exact aliases and known wildcard or regular-expression suffixes to the instance. Inspect the installed routes with `resolvectl domain yggtail-a1b2c3`. In `all` mode the instance also takes unmatched queries. While that mode is active, a hung daemon can interrupt DNS for the host.

With dnsmasq or Unbound, set `dns.systemd_resolved` to `off`. Obtain the resolver address from `yggtail status --id a1b2c3`. For example, for the base domain `test.lab` and an instance listening at `fda1:b2c3:0abc::1234` on port 5353, use the following dnsmasq rule.

```ini
server=/test.lab/fda1:b2c3:0abc::1234#5353
```

For Unbound, configure a forward zone.

```text
forward-zone:
    name: "test.lab."
    forward-addr: fda1:b2c3:0abc::1234@5353
```

Add the same routes for exact aliases and fixed suffixes outside the base domain. Use the actual address, port and domains of your instance. Set explicit upstream servers in `dns.nameservers` when the host's only system nameserver points back to yggtail.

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
