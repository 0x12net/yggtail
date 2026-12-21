# 3. Starting codebase and rules for working with the fork

## 3.1. Repository

- The repository is a fork of yggdrasil-go on GitHub:
  `git@github.com:0x12net/yggtail.git`. The local working copy is the project
  root (the plan lies in the root as `PLAN.md`): remote `origin` is the fork,
  remote `upstream` is
  `https://github.com/yggdrasil-network/yggdrasil-go.git`, full history (not
  shallow). The `develop` branch mirrors upstream; development happens in the
  `yggtail` branch from commit `c26760b` (v0.5.15-7).
- The Go module stays `github.com/yggdrasil-network/yggdrasil-go`, so as not
  to rewrite imports and to make pulling upstream easier.
- The product is a single `yggtail` binary from `cmd/yggtail/`: daemon and CLI
  in one. `cmd/yggdrasil`, `cmd/yggdrasilctl`, `cmd/genkeys` are not removed
  and must build (this is checked in CI), but they are not part of the
  deliverable.

## 3.2. Rules for changing upstream code

The goal is a fork that stays mergeable with upstream without trading design
quality for small diffs (owner's decision, 2026-12-05).
- Every change in an upstream file is marked with a `// yggtail: <reason>`
  comment and listed in section 11.
- Logic goes into new files: new packages under `src/yt`, or `yggtail_*.go`
  files inside an upstream package when it needs unexported state. Upstream
  files get only short call sites, options and hooks, so merge conflicts stay
  small and predictable.
- Design quality wins over a minimal diff: if a hook would force duplicated
  logic or a workaround, the upstream code is changed directly, marked and
  listed.
- Upstream tests stay green and `cmd/yggdrasil`, `cmd/yggdrasilctl`,
  `cmd/genkeys` build. Their runtime behavior is not checked manually.
- The encrypted, network and types packages of Ironwood live in src/ironwood.
  ORIGIN records the upstream revision. Fork changes follow the same marker
  rule.
- Syncing: a periodic `git merge upstream/develop` into `yggtail`, then
  section 11 is walked as a checklist and the full test suite is run.

## 3.3. Allowed new dependencies

| Package | Purpose |
| --- | --- |
| `github.com/miekg/dns` | DNS server and forwarder |
| `github.com/huin/goupnp` | UPnP-IGD |
| `github.com/jackpal/go-nat-pmp` | NAT-PMP |

Already in `go.mod` and used: `golang.org/x/crypto` (blake2b,
chacha20poly1305, scrypt), `golang.org/x/net` (`ipv6` control messages for the
resolver's arrival check), `github.com/hjson/hjson-go/v4` (including
`hjson.Node` for editing HJSON while preserving comments),
`github.com/vishvananda/netlink` (conntrack), `github.com/quic-go/quic-go`
(`quic.Transport`), `filippo.io/edwards25519` and
`github.com/bits-and-blooms/bloom/v3` (imported by the vendored Ironwood,
`src/ironwood`; indirect upstream). `scripts/lint.py` fails when go.mod has a
direct requirement that neither the upstream merge base nor this section
names. nftables and systemd-resolved are invoked via the `nft` and
`resolvectl` binaries (`os/exec`), without D-Bus and without nftables netlink
libraries.

## 3.4. New packages

| Package | Responsibility |
| --- | --- |
| `src/yt/keys` | keys, PEM, fingerprints |
| `src/yt/manifest` | schema, HJSON parsing, validation, signing and verification of envelopes |
| `src/yt/trust` | `trust.json`, manifest acceptance rules, trust states |
| `src/yt/statefile` | atomic, synced replacement of a state file; used for keys, `trust.json`, `peers.cache`, the endpoint sequence and the `resolv.conf` backup |
| `src/yt/ext` | ext message subtypes and body limit (section 6.1); package node routes by subtype |
| `src/yt/endpoints` | collecting own addresses, signing and verifying endpoint records (section 5.4) |
| `src/yt/linkmgr` | automatic link management |
| `src/yt/natt` | external address, UPnP/NAT-PMP, hole punching |
| `src/yt/beacon` | blind multicast beacons |
| `src/yt/acl` | ACL compilation, nftables generation, conntrack |
| `src/yt/dns` | resolver, forwarder, integration with resolved |
| `src/yt/invite` | invite file format, encryption |
| `src/yt/config` | local config (HJSON), default values |
| `src/yt/wirelimits` | serialized size limits of manifest envelopes, endpoint records and invite files, shared by gossip, push and invites |
| `src/yt/overlay` | prefixes of this machine's networks plus `200::/7`, used by the underlay filters (section 5.8) |
| `src/yt/node` | node assembly: lifecycle, wiring of subsystems, admin API handlers; manifest and endpoint record gossip (`gossip.go`, `discovery.go`), manifest push server and client (`push.go`, section 6.7); the peer address cache `peers.cache` (section 5.5) |
| `cmd/yggtail` | CLI and daemon |
