# yggtail

yggtail runs a private IPv6 mesh on Linux. Each instance pins the root keys of one network. A signed manifest identifies its members. Build the combined daemon and CLI with `go build ./cmd/yggtail`.

## Rotating a root key

1. On the admin machine, run `yggtail keygen --out next-root.key`. Record its public key and fingerprint.
2. Run `yggtail net root add <new-public-key>`, then `yggtail net sign --root-key root.key`. The old root now authorizes both keys.
3. Transfer only `network.signed` to a member and run `yggtail net publish network.signed` there. Verify that each node reports the new serial and both fingerprints in `yggtail status`. Give offline nodes time to receive this intermediate manifest.
4. On the admin machine, run `yggtail net root remove <old-public-key>` and `yggtail net sign --root-key next-root.key`. Publish the resulting envelope. Keep using the new key for subsequent signatures.
5. For a node that missed the intermediate manifest, verify the new public key out of band, stop that instance, run `yggtail trust reset --id <id> --root <new-public-key>`, and start it again.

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

## DNS for a yggtail instance

The default `domains` mode routes the network's base domain, exact aliases and known wildcard or regular-expression suffixes to the instance. Inspect the installed routes with `resolvectl domain yggtail-3c`. In `all` mode the instance also takes unmatched queries. While that mode is active, a hung daemon can interrupt DNS for the host.

With dnsmasq or Unbound, set `dns.systemd_resolved` to `off`. Obtain the resolver address from `yggtail status --id 3c`. For example, for the base domain `test.lab` and an instance listening at `fd5a:3c00::1234` on port 5353, use the following dnsmasq rule.

```ini
server=/test.lab/fd5a:3c00::1234#5353
```

For Unbound, configure a forward zone.

```text
forward-zone:
    name: "test.lab."
    forward-addr: fd5a:3c00::1234@5353
```

Add the same routes for exact aliases and fixed suffixes outside the base domain. Use the actual address, port and domains of your instance. Set explicit upstream servers in `dns.nameservers` when the host's only system nameserver points back to yggtail.
