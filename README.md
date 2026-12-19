# yggtail

A private network for your Linux machines that works like Tailscale, but has
no coordination server. Nodes connect peer to peer, find each other on their
own and get stable IPv6 addresses, names and access rules. One signed file,
the **manifest**, decides who is in the network; the key that signs it never
leaves the administrator's machine.

yggtail is built on the networking core of
[Yggdrasil](https://github.com/yggdrasil-network/yggdrasil-go).

## How it works

- The administrator keeps a **root key** and signs the manifest: members,
  names, tags, access rules and DNS. Every node trusts that root key (there
  may be several) and accepts only manifests it signed.
- A machine joins with an **invite**: an encrypted file with the signed
  manifest inside. The new node brings the manifest that lists it into the
  network itself, so adding a node needs no other step.
- Members link to each other over **QUIC or TLS**, and only to each other: a
  key that is not in the manifest never gets a link. Traffic finds its way
  through other members when two nodes cannot reach each other directly.
- Every node gets a stable address in the network's own `fd<id>::/32` range,
  derived from its node ID, and a name under the network's domain.

A picture of the whole system is in
[section 1.5 of the specification](docs/spec/01-goal.md#15-overview).

## Features

- **No server.** No coordination service, no DHT, no public rendezvous
  points; one reachable member is enough to bring others in.
- **Signed membership.** Several root keys, root key rotation, node removal
  that typically takes effect across the network within seconds.
- **Post-quantum protection.** ML-DSA-65 root and node authentication,
  TLS 1.3 and QUIC with X25519MLKEM768, and authenticated end-to-end
  X25519 + ML-KEM-768 sessions with ChaCha20-Poly1305 traffic protection.
  Relays hold no endpoint session keys.
- **Getting through NAT.** Address discovery through neighbors, UPnP and
  NAT-PMP port mapping, UDP hole punching, relaying through members.
- **LAN discovery.** Encrypted multicast beacons: outsiders on the LAN see
  neither the node key nor its port.
- **Access control.** Allow-only rules by node name, tag or subnet and port,
  enforced by nftables on every receiving node; revoked TCP connections are
  cut at once.
- **DNS.** `<name>.<domain>`, wildcards, your own domains and reverse lookups,
  through systemd-resolved (only the network's names), `/etc/resolv.conf`, or
  left to your own resolver.
- **Subnet routing.** A node can route a LAN behind it into the network.
- **Several networks on one machine**, each with its own address range.
- **Sharing port 443** with a website through SNI passthrough.
- **Hardened service.** Authenticated, channel-bound link handshake;
  sandboxed systemd and OpenRC services; packages for Debian and Alpine, a
  Docker image, init scripts for systemd, OpenRC and BusyBox.

## Not included

Other operating systems and mobile clients, a GUI, IPv4 inside the network,
single sign-on and device policies, exit nodes, and connecting to the public
Yggdrasil network. The full list is in
[section 1.3 of the specification](docs/spec/01-goal.md#13-out-of-scope).

## Status

Pre-release. No network is deployed yet, so protocols and file formats may
still change without compatibility until the first release.

## Getting started

Build the single binary (daemon and CLI) with Go 1.27 or later:

```sh
go build ./cmd/yggtail
```

Then follow the [quick start](docs/usage.md#1-quick-start): create a network
on the admin machine, add the first node, join it with its invite and start
the service.

## Documentation

- [docs/usage.md](docs/usage.md): commands, configuration, the manifest,
  running the service, common tasks and troubleshooting.
- [docs/spec/](docs/spec/README.md): security invariants, design decisions,
  file formats and protocols.
- For contributors: [CLAUDE.md](CLAUDE.md) (rules and checks) and
  [PLAN.md](PLAN.md) (open work).

## Relation to Yggdrasil

yggtail is a fork of yggdrasil-go. It keeps the upstream link layer and
routing, with Ironwood copied into the tree, and adds its own node identities,
end-to-end sessions and everything above them. The changes to upstream code
are listed in
[section 11 of the specification](docs/spec/11-core-changes.md), so the fork
stays mergeable. A yggtail network is closed and does not interoperate with
regular Yggdrasil nodes. The upstream `yggdrasil`, `yggdrasilctl` and
`genkeys` commands still build but are not part of yggtail.
Upstream's `build`, `build.bat` and most of `contrib/` are kept only for
cheap merges and are neither maintained nor tested here; see
[contrib/README.md](contrib/README.md) for what yggtail does maintain.

## License

LGPLv3 with a linking exception, as upstream Yggdrasil. See [LICENSE](LICENSE).
