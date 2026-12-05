# yggtail: plan and specification for extending yggdrasil-go

This document is the complete technical specification for the implementer (including an agent). Everything needed for the implementation is described here: decisions, formats, protocols, API, CLI, work order and acceptance criteria. If anything in the code contradicts the document, the document is right. If the document does not cover something, the implementer chooses the simplest solution compatible with section 13 (security invariants) and records it in section 15.

## Contents

0. How to work with the document
1. Goal, scope, glossary
2. Decisions made (summary)
3. Starting codebase and rules for working with the fork
4. Architecture and node lifecycle
5. Data formats
6. Protocols
7. Subsystems
8. Local config
9. CLI
10. Admin API
11. Changes to the yggdrasil-go core
12. Stages and tasks
13. Security invariants
14. Test bench
15. Assumptions made during detailing

---

## 0. How to work with the document

- **Work process.** The agent takes one task from section 12, implements it with tests, runs `go build ./...`, `go vet ./...` and `go test ./...` (and the test bench, if the task needs it) and stops with a report: what was done, which files were changed, test results, which assumptions were added to section 15. After that the project owner accepts the work locally.
- **Commits.** The agent does not commit during a stage. A commit is made when the stage is complete: all tasks of the stage are done, the acceptance criteria are passed, and the owner has accepted the stage. One commit per stage, the message starts with the stage number (`stage 1: …`), the body lists the tasks of the stage. Pushing to the fork happens only on the owner's command.
- Implementation proceeds strictly by the stages of section 12. Within a stage, tasks are done in the order given, unless the stage defines its own order (stage 6). The next stage starts only after the acceptance criteria of the previous one are met.
- Every task ends with tests (unit and, where specified, integration tests on the test bench from section 14). A task without tests is not considered done.
- Changes to upstream code (`src/core`, `src/ipv6rwc`, `src/multicast`, `src/address`, `src/tun`, `src/admin`) are allowed only from the list in section 11. Everything else is written in new packages.
- **Superseded text.** Task tables and acceptance criteria of completed stages are a historical record. Where a later stage changed a decision, the subsystem sections (4–11) and the later task describe the current behavior; superseded passages are marked with a reference to the task that replaced them.
- New external dependencies are allowed only from the list in section 3.3.
- References of the form `file.go:N` point to commit `c26760b` (v0.5.15-7). If lines have shifted, search by function name.
- **Language.** All development is done in English:
  - code: identifiers, comments (including `// yggtail: <reason>` markers), tests and test names;
  - everything the product user sees: CLI messages and errors, logs, `status` output, invite and hint texts, comments of the `default.hjson` config template, unit files and init scripts;
  - documentation in the repository (README, `docs/`), commit messages, PR and issue descriptions.

  `PLAN.md` itself is also maintained in English, and edits to it (including section 15) are made in English.
- **Communication with the owner.** In chat with the owner, the agent writes in the language the owner writes in. Task reports are also in the owner's language.

## 1. Goal, scope, glossary

### 1.1. Goal

A replacement for Tailscale without a coordination server, based on yggdrasil-go. The network is peer-to-peer and isolated. Nodes find each other automatically. Network membership, names and access policies are defined by the **manifest** — a document signed with a root key that all nodes trust.

### 1.2. Target platform

Linux only (x86_64, arm64). nftables is considered a standard environment; without it a node works only with an explicit `firewall: "none"`.

- **Init systems** — as in upstream ([contrib](contrib)): systemd, OpenRC, BusyBox init. Scripts for all three are included in the repository (task 1.11).
- **systemd-resolved** is not required. How the machine's DNS reaches the node is the explicit setting `dns.system` (section 8): `"resolved"`, `"resolv.conf"` (the node overwrites `/etc/resolv.conf`) or `"off"` (the user routes queries to the resolver).

### 1.3. Out of scope

- Other OSes, mobile clients, GUI, web console.
- SSO, MFA, device posture, key expiration, audit logs, SCIM, MDM, webhooks.
- IPv4 inside the network (subnet router for IPv4, 4via6).
- DHT and any external rendezvous points, including the public Yggdrasil network.
- Invite tokens and "temporary members".
- Signing delegation and threshold signatures (k of n).
- Compatibility with regular Yggdrasil nodes.
- Stage 5 (userspace mode, exit node) is not planned.

### 1.4. Glossary

| Term | Meaning |
| --- | --- |
| node | a `yggtail run` process for one network on one machine |
| node key | the node's ed25519 key; the public part is the node's identity |
| root key | an ed25519 key used to sign the manifest; there may be several |
| manifest | a root-signed document: network id, root keys, nodes, ACL, DNS |
| network id | 24 random bits, written as 6 lowercase hex characters (`"a1b2c3"`); defines the address prefix `fd<id>::/32` |
| endpoint record | a record signed with the node key containing its external addresses |
| ext message | a new message on top of ironwood sessions (section 6.1) |
| bootstrap | a hint of a network node's address, optionally pinned to its key with `?key=` (from an invite, `run --bootstrap`, `connect`); used when the node has no links |
| manifest push | delivery of a signed manifest to a member over a separate ALPN connection that never becomes a link: by a joining node or by `net publish` from the admin machine (section 6.7) |
| admin machine | the machine with `root.key` and the admin working directory (section 9.2); it does not have to be a node |
| invite | a passphrase-encrypted file (`<name>.invite`) with the network id, root keys, bootstrap hints, the signed manifest and optionally the node key; used to join a node (section 5.6) |
| link | a transport connection between neighbors (quic, tls) |
| `KeyFilter` | the "key is a manifest member" check for all links |

## 2. Decisions made (summary)

1. **The network is isolated.** Nodes establish links only with manifest members. Nodes in different LANs need at least one node that the others can dial: a public IP, a UPnP / NAT-PMP mapping, a manually forwarded port or a global IPv6 address without an inbound firewall. Hole punching (section 6.6) does not remove this requirement, because the punch offer, observed addresses and endpoint records travel over links that already exist. Once two nodes have a direct punched link they keep it without the reachable node; nodes behind two symmetric NATs always relay through it. Nodes in one LAN find each other by multicast without it.
2. **The manifest** is signed only by root. There may be several root keys; a signature by any trusted key is sufficient. There is no delegation.
3. **The manifest version** is `serial` (uint64, unix time of signing, strictly increasing). There is no separate issue date.
4. **Trust in root keys.** A node obtains root keys only from an invite (or, for repair, from `trust reset`). There is no trust on first use (TOFU). A new manifest is verified against the keys the node trusts *now*. After a manifest is accepted, its `root_keys` entirely replace the trusted keys. There are no rotation chains.
5. **There are no node addresses in the manifest.** Nodes announce their addresses themselves via signed endpoint records; the records spread by gossip and are cached on disk.
6. **Network size** is tens of nodes. The manifest is transmitted whole, there are no deltas.
7. **We do not use DHT.**
8. **The network id defines the prefix** (section 7.3): the network is `fd<id>::/32` (for `a1b2c3`: `fda1:b2c3::/32`), nodes are `fda1:b2c3:0…/128`, node subnets `fda1:b2c3:1…::/64`. The id is random, so networks do not collide in practice. There may be several instances (networks) on one machine.
9. **We do not use `GroupPassword`.** Isolation is provided by `KeyFilter`.
10. **There is no network name.**
11. **Multicast with blind beacons:** a beacon contains neither the node key nor the open port. Multicast links go through `KeyFilter`.
12. **Joining by invite file.** An invite is always a passphrase-encrypted file with the signed manifest inside; the node key is either inside it or supplied by the node (`--key`). The first node of a network joins the same way. The joining node delivers the new manifest to the network itself (section 6.7), so adding a node needs no publishing.
13. **Transports:** only `quic` and `tls`, by default on port `0x5a00 + <last byte of id>`. `tcp`, `ws` and `wss` are forbidden. A node behind a reverse proxy is reached via `tls` with SNI passthrough (section 7.5). Proxies for outgoing connections are not supported.
14. **The local config** contains only machine settings. State is stored separately.
15. **The format** of the local config and of the manifest source is HJSON. The signed manifest is JSON in an envelope.
16. **Upstream DNS:** `network.nameservers` in the manifest is the DNS for the whole network. A non-empty `dns.nameservers` in the local config replaces it on that machine. There is no "system DNS" keyword.
17. **ACLs** are allow-only. The `acl` field is mandatory; `net init` creates a manifest with a single rule that allows all traffic between nodes (`{from: ["*"], to: ["*"], ports: ["*"]}`); subnets behind nodes stay closed. Filtering is done by the receiver via nftables.
18. **DNS:** names `<name>.<base_domain>` and `*.<name>.<base_domain>` automatically, plus the node's `domains` (exact names and wildcards, any domains). `dns.system` (section 7.8): `"resolved"` (default) sends only the network's domains and reverse zones to the resolver (split DNS); `"resolv.conf"` points all of the machine's DNS at the resolver, which forwards everything else upstream, like Tailscale's direct mode; `"off"` leaves the system alone.
19. **The root key does not leave the admin's machine.** The admin signs the manifest locally and publishes it from the same machine: `yggtail net publish` pushes `network.signed` straight to reachable members (section 6.7). The admin machine does not need to be a node, and the `net` commands work without a running node.

## 3. Starting codebase and rules for working with the fork

### 3.1. Repository

- The repository is a fork of yggdrasil-go on GitHub: `git@github.com:0x12net/yggtail.git`. The local working copy is the project root (the plan lies in the root as `PLAN.md`): remote `origin` is the fork, remote `upstream` is `https://github.com/yggdrasil-network/yggdrasil-go.git`, full history (not shallow). The `develop` branch mirrors upstream; development happens in the `yggtail` branch from commit `c26760b` (v0.5.15-7).
- The Go module stays `github.com/yggdrasil-network/yggdrasil-go`, so as not to rewrite imports and to make pulling upstream easier.
- The product is a single `yggtail` binary from `cmd/yggtail/`: daemon and CLI in one. `cmd/yggdrasil`, `cmd/yggdrasilctl`, `cmd/genkeys` are not removed and must build (this is checked in CI), but they are not part of the deliverable.

### 3.2. Rules for changing upstream code

The goal is a fork that stays mergeable with upstream without trading design quality for small diffs (owner's decision, 2026-12-05).
- Every change in an upstream file is marked with a `// yggtail: <reason>` comment and listed in section 11.
- Logic goes into new files: new packages under `src/yt`, or `yggtail_*.go` files inside an upstream package when it needs unexported state. Upstream files get only short call sites, options and hooks, so merge conflicts stay small and predictable.
- Design quality wins over a minimal diff: if a hook would force duplicated logic or a workaround, the upstream code is changed directly, marked and listed.
- Upstream tests stay green and `cmd/yggdrasil`, `cmd/yggdrasilctl`, `cmd/genkeys` build. Their runtime behavior is not checked manually.
- Ironwood is not forked; problems found there are reported upstream.
- Syncing: a periodic `git merge upstream/develop` into `yggtail`, then section 11 is walked as a checklist and the full test suite is run.

### 3.3. Allowed new dependencies

| Package | Purpose |
| --- | --- |
| `github.com/miekg/dns` | DNS server and forwarder |
| `github.com/huin/goupnp` | UPnP-IGD |
| `github.com/jackpal/go-nat-pmp` | NAT-PMP |

Already in `go.mod` and used: `golang.org/x/crypto` (blake2b, chacha20poly1305, scrypt), `github.com/hjson/hjson-go/v4` (including `hjson.Node` for editing HJSON while preserving comments), `github.com/vishvananda/netlink` (conntrack), `github.com/quic-go/quic-go` (`quic.Transport`). nftables and systemd-resolved are invoked via the `nft` and `resolvectl` binaries (`os/exec`), without D-Bus and without nftables netlink libraries.

### 3.4. New packages

| Package | Responsibility |
| --- | --- |
| `src/yt/keys` | keys, PEM, fingerprints |
| `src/yt/manifest` | schema, HJSON parsing, validation, signing and verification of envelopes |
| `src/yt/trust` | `trust.json`, manifest acceptance rules, trust states |
| `src/yt/statefile` | state directory: atomic writes, node key, manifest, cache |
| `src/yt/ext` | ext message codec, routing by subtype |
| `src/yt/gossip` | propagation of the manifest and endpoint records; manifest push server and client (section 6.7) |
| `src/yt/endpoints` | collecting own addresses, endpoint records, address cache |
| `src/yt/linkmgr` | automatic link management |
| `src/yt/natt` | external address, UPnP/NAT-PMP, hole punching |
| `src/yt/beacon` | blind multicast beacons |
| `src/yt/acl` | ACL compilation, nftables generation, conntrack |
| `src/yt/dns` | resolver, forwarder, integration with resolved |
| `src/yt/invite` | invite file format, encryption |
| `src/yt/config` | local config (HJSON), default values |
| `src/yt/overlay` | prefixes of this machine's networks plus `200::/7`, used by the underlay filters (section 7.3) |
| `src/yt/node` | node assembly: lifecycle, wiring of subsystems, admin API handlers |
| `cmd/yggtail` | CLI and daemon |

## 4. Architecture and node lifecycle

### 4.1. Components

```
                    ┌──────────────── yggtail run --id a1b2c3 ─────────────────┐
  config.hjson ───► │ node                                                      │
  /var/lib/...  ◄──►│  ├─ trust/manifest ── KeyFilter ──► core (ironwood)       │◄─ links quic/tls
                    │  ├─ gossip ◄── ext messages ───────► core                 │
                    │  ├─ endpoints + natt (UPnP, observed, punch)              │
                    │  ├─ linkmgr ── CallPeer/CloseLinksTo ──► core             │
                    │  ├─ beacon (multicast)                                    │
                    │  ├─ ipv6rwc + tun (yggtail-a1b2c3, fda1:b2c3::/32)        │
                    │  ├─ acl ──► nft (table inet yggtail_a1b2c3), conntrack    │
                    │  ├─ dns ──► resolvectl | /etc/resolv.conf (dns.system)    │
                    │  └─ admin API ◄── /run/yggtail/a1b2c3.sock ◄── CLI        │
                    └───────────────────────────────────────────────────────────┘
```

### 4.2. Node states

| State | Condition | tun | Links | What it does |
| --- | --- | --- | --- | --- |
| `pending` | `trust.json` exists, there is no accepted manifest or the node's own key is not in the manifest | not up | outgoing only, to any keys (from stage 6: only member keys if a manifest is stored, section 7.2); incoming forbidden | connects to bootstrap addresses, the cache and neighbors from multicast, requests the manifest |
| `active` | a manifest is accepted, own key is in `nodes` | up | `KeyFilter` per manifest | full functionality |

Transitions:
- `pending → active`: a manifest containing the node's own key is accepted.
- `active → pending`: a manifest without the node's own key is accepted (the node is excluded). tun is brought down, the nft table is replaced with the "deny-all" table, DNS is detached from the system (section 7.8).
- A manifest with a higher serial rejected because of an unknown signer is not a state: it is reported in `status` (section 7.1, "Missed rotation").

### 4.3. Startup order of `yggtail run --id <id>`

1. Read the config (`/etc/yggtail/<id>/config.hjson`; if the file does not exist, use default values) and the state (`/var/lib/yggtail/<id>/`). If `trust.json` or `node.key` is missing, exit with the error "node is not joined, use `yggtail join`". If `trust.id` does not match `--id`, exit with an error. Configuration conflicts that are known before startup are also fatal here: an invalid `tun.name`, the network prefix already routed on another interface (section 7.3), a listener port taken by another instance (section 7.3).
2. `address.SetNetwork(id)` (section 11, item 7) — strictly before core is created.
3. If `firewall = "nftables"`, install the "deny everything except service ICMPv6" table (section 7.7). If this fails, exit with an error (fail closed). tun is brought up only after this step.
4. Create core: node key, `KeyFilter`, `PeerFilter` (section 7.2), listeners (section 7.5), ext handler.
5. Load `manifest.signed`, if it exists. It is local state that the node wrote itself after accepting it (section 7.1), so its signatures are not re-verified: the payload is parsed, schema-validated and its id is checked against `trust.json` (stage 6, task 6.14). A file that fails these checks is ignored with a warning, and the node starts in `pending`. If the node's own key is in `nodes`, switch to `active`.
6. Start admin API, gossip, endpoints, natt, linkmgr, beacon.
7. In `active`: bring up tun (the "deny-all" table is already in place), apply the manifest ACL, start DNS and connect it to the system according to `dns.system` (section 7.8). If applying the manifest ACL fails, the "deny-all" table remains, `status` shows `acl: error`, the next attempt happens on the next manifest or after 60 s.
8. On SIGTERM or SIGINT, strictly in this order:
   1. detach DNS from the system: `resolvectl revert` or restore `/etc/resolv.conf` (section 7.8), then stop the resolver;
   2. bring down tun;
   3. delete the nft table;
   4. remove UPnP / NAT-PMP mappings (section 7.6);
   5. close links and stop the admin API (the socket file is removed);
   6. save the cache.

   **After a crash or SIGKILL:** tun disappears with the process (it is not persistent); the nft table stays, matches only the vanished interface and is replaced atomically at the next start (step 3); UPnP mappings expire with their lease (section 7.6); `/etc/resolv.conf` is restored by `ExecStopPost` or the init script's `stop` (section 7.8); with `"resolved"`, resolved drops the interface's settings when the interface disappears.

## 5. Data formats

### 5.1. Keys and fingerprints

- **Public key** ed25519 in text formats: 64 lowercase hex characters (as in Yggdrasil).
- **Private key** on disk: PEM `PRIVATE KEY` (PKCS#8), permissions `0600`. Root keys and node keys are stored in the same format.
- **Key fingerprint:**

  ```
  fp = lower(base32_nopad(sha256(pubkey)))[0:20], split into groups of 4 with "-"
  alphabet: standard RFC 4648 base32 in lowercase: a–z and 2–7
  example: k3fq-x2qa-7mde-pp6l-czta
  ```

  The fingerprint is printed in `status`, `keygen`, `join` and `net` commands. Fingerprints are for human verification. Commands that establish trust (`trust reset --root`) accept only full keys; a fingerprint is allowed where it merely selects an already known key (`net root remove`).

### 5.2. Signed envelope

One format for the manifest and endpoint records:

```json
{"v":1,"payload":"<base64 std>","sigs":[{"key":"<hex pub>","sig":"<base64 std>"}]}
```

- Signature: `ed25519.Sign(priv, context || 0x00 || payload_bytes)`.
  - For the manifest, `context = "yggtail-manifest-v1"`.
  - For an endpoint record, `context = "yggtail-endpoint-v1"`.
- The `payload` bytes are verified as is. JSON canonicalization is not needed and is not done.
- `sigs`: 1 to 8 signatures. The envelope is valid if at least one signature is made by a trusted key and is correct. Signatures by unknown keys are ignored.
- Multiple signatures are applied in a single call: `net sign --root-key a.key --root-key b.key`. Adding a signature to an already signed envelope is not needed and not supported.

### 5.3. Manifest

#### Source (HJSON, written by the admin)

```hjson
{
  network: {
    # network id: 6 hex digits (24 bits), random; set in `net init`, never changes
    id: "a1b2c3"
    # node names of the form nas.host.server
    base_domain: "host.server"
    # optional: DNS for the whole network; node resolvers forward names
    # outside the manifest here (a node's dns.nameservers overrides it)
    nameservers: ["9.9.9.9", "1.1.1.1"]
    # set by `net sign`, do not edit by hand
    serial: 1796292000
  }
  root_keys: ["<hex pub>", "<hex pub>"]
  nodes: [
    {
      name: "nas"
      key: "<hex pub>"
      tags: ["server"]
      domains: [
        "git.example.com"
        "*.media.home"
        "wiki.corp.local"
        "docs.corp.local"
      ]
    }
    {
      name: "laptop"
      key: "<hex pub>"
      tags: ["admin"]
    }
  ]
  acl: [
    { from: ["tag:admin"], to: ["*"], ports: ["*"] }
    { from: ["*"], to: ["tag:server"], ports: ["tcp/443", "tcp/22"] }
  ]
}
```

#### Payload (JSON inside the envelope)

The payload is the same document in JSON, as produced by `encoding/json` from a Go struct. Fields and validation rules:

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `network.id` | string | yes | `^[0-9a-f]{6}$` |
| `network.base_domain` | string | yes | valid DNS name, 1–10 labels, no trailing dot, lowercase |
| `network.nameservers` | []string | no | 0–4 elements; each is an IP or `IP:port`, or `[IPv6]:port` |
| `network.serial` | uint64 | yes | > 0 |
| `root_keys` | []string | yes | 1–8 unique hex keys |
| `nodes` | []object | yes | 1–250 elements (`net init` writes an empty list; `net sign` fails until a node is added) |
| `nodes[].name` | string | yes | `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`, unique |
| `nodes[].key` | string | yes | hex key, unique, does not match any of `root_keys` |
| `nodes[].tags` | []string | no | 0–32, each matching the same regexp as the name |
| `nodes[].domains` | []string | no | 0–64, see below |
| `acl` | []object | yes | 0–250 rules; an empty array is allowed and means "deny-all" (warning at `net sign`) |
| `acl[].from`, `acl[].to` | []string | yes | 1–64 selectors, grammar in section 7.7 |
| `acl[].ports` | []string | yes | 1–64 entries, grammar in section 7.7 |

`domains` entries:
- exact name: a valid DNS name; matches only itself;
- wildcard: `*.` + a valid DNS name; matches names with at least one label before the suffix, not the suffix itself.

Regular expressions (`re:`) are not supported (stage 6, task 6.13); an entry starting with `re:` is not a valid DNS name, so such a manifest fails validation at `net sign` and on nodes (section 7.1).

All names are converted to lowercase.

Overall limits:
- Payload is at most 40 KiB; this is checked at `net sign`. After base64 (×4/3) this is ~54 KiB plus up to 8 signatures (~1.3 KiB), so the envelope fits into a single ext message (60 KiB). In practice this is 150–250 nodes depending on the number of domains and ACL rules. Size is what is considered limiting; the limits on element counts are an upper bound.
- Unknown fields are an error at `net sign` and a warning when received on a node (for compatibility with future versions).

Errors at `net sign`:
- duplicate name or key;
- the same exact name in `domains` of two nodes;
- the same wildcard in `domains` of two nodes;
- an entry in `domains` (exact name or wildcard suffix) equals `base_domain` or lies under it: that namespace holds only the automatic names `<name>.<base_domain>` and `*.<name>.<base_domain>` (section 7.8);
- an entry in `domains` equals or lies under `ip6.arpa` or `in-addr.arpa`: with `"resolved"` it would take over reverse DNS of the whole machine;
- an entry in `network.nameservers` is inside the network prefix `fd<id>::/32`;
- two nodes have the same address or the same subnet (section 7.3; regenerate the key of one of them);
- an ACL selector refers to a nonexistent name or tag;
- invalid port entry.

Warnings at `net sign`:
- an ACL rule whose `to` does not match any node;
- a wildcard or `base_domain` with a single label (`*.com`, `lan`): the resolver of every node with `dns.system: "resolved"` takes over that whole top-level domain;
- `network.nameservers` is empty: nodes without resolved and without a local `dns.nameservers` cannot resolve external names.

#### File `manifest.signed`

The envelope from section 5.2 with the manifest payload. It is stored this way both in the node state and on the admin's side.

### 5.4. Endpoint record

Payload (JSON):

```json
{"v":1,"id":"a1b2c3","key":"<hex pub of the node>","seq":1796292000123,"endpoints":["quic://203.0.113.5:23235","tls://203.0.113.5:23235","quic://192.168.1.10:23235"],"nat":"cone","punch":true}
```

| Field | Rules |
| --- | --- |
| `seq` | uint64; the node sets `max(prev_seq + 1, unix_ms)` and saves `prev_seq` in its state |
| `endpoints` | 0–16 URIs up to 200 characters long; schemes `quic`, `tls`; host is an IP or DNS name; port is required; no path, query or fragment |
| `nat` | `none` (external address equals local), `cone`, `symmetric` or `unknown` |
| `punch` | bool; `true` if the node accepts hole punching (`nat.hole_punching = true` in the config and hole punching is not disabled). Missing field = `false` |

Forbidden hosts in `endpoints`:
- loopback, unspecified, multicast, link-local (`fe80::/10`, `169.254.0.0/16`);
- the prefixes of the networks of this machine (section 7.3) and `200::/7`.

The envelope is signed with the node key, `context = "yggtail-endpoint-v1"`, exactly one signature. The whole record envelope is at most 6 KiB; larger ones are rejected.

A node accepts a record if:
- the envelope is valid and signed by the key from the `key` field;
- `id` matches the network id;
- `key` is in the current manifest;
- `seq` is greater than the saved one;
- all endpoints passed the filter. Invalid endpoints are dropped, and the record is accepted with the rest.

### 5.5. Node state `/var/lib/yggtail/<id>/`

Directory permissions `0700`.

| File | Format | Contents |
| --- | --- | --- |
| `node.key` | PEM | node private key, `0600` |
| `trust.json` | JSON | `{"v":1,"id":"a1b2c3","root_keys":["<hex>"]}` |
| `manifest.signed` | envelope | last accepted manifest |
| `peers.cache` | JSON | see below |
| `seq` | text | last `seq` of its own endpoint record |
| `resolv.conf.orig` | text | only with `dns.system: "resolv.conf"` while the node owns `/etc/resolv.conf` (section 7.8) |

Backup: only `node.key` identifies the node (its address and subnet derive from it, section 7.3). To restore a node on a clean machine, the admin issues `net invite --name <name>` and the node joins with `--key node.key`; `peers.cache` and `seq` are rebuilt. Losing `node.key` means a new key, a new address and `net add-node` with the new key.

`peers.cache`:

```json
{"v":1,"records":{"<hex key>":<endpoint record envelope>},"dial":{"quic://203.0.113.5:23235":{"last_ok":1796292000,"fails":0}},"bootstrap":["quic://203.0.113.5:23235"]}
```

- `bootstrap`: address hints, pinned to a key with `?key=` or not: from the invite, `run --bootstrap`, `connect`. Up to 8 are kept (new ones evict old ones), they survive restarts. Used when the node has no links at all (in `pending` and in `active`, section 7.4). `yggtail connect --forget <URI>` removes a hint.

Write rules:
- All files are written atomically: first to a temporary file, then `fsync` and `rename`.
- The cache is saved no more often than once per 30 s and when the node stops.
- On load, records of nodes that are not in the manifest are discarded.

### 5.6. Invite

An invite is a file (stage 6, task 6.5; section 15, item 68), always encrypted with a passphrase. `net invite --name` writes it as `<name>.invite` with permissions `0600` (section 9.4); `join` reads it from a path or from stdin (`-`). There are no invite strings or URIs.

File (JSON, at most 128 KiB):

```json
{"v":1,"kdf":{"alg":"scrypt","log2n":16,"r":8,"p":1},"salt":"<base64 std, 16 bytes>","nonce":"<base64 std, 24 bytes>","ct":"<base64 std>"}
```

- key: `scrypt(passphrase, salt, N=2^log2n, r, p, len=32)`; generated with `log2n = 16, r = 8, p = 1`; the decoder accepts `log2n` 15–18, `r` 8, `p` 1 and `alg` only `scrypt`;
- cipher: XChaCha20-Poly1305;
- AD: `yggtail-invite-v1` followed by the bytes `log2n`, `r`, `p`;
- the passphrase is at least 8 characters (checked when generating; section 15, item 67).

Plaintext (JSON):

```json
{"v":1,"id":"a1b2c3","name":"laptop","root_keys":["<hex>"],"bootstrap":["quic://203.0.113.5:23235?key=<hex>","tls://vpn.example.com:443"],"manifest":"<base64 std of the manifest envelope>","key":"<hex of the 32-byte ed25519 seed>"}
```

| Field | Rules |
| --- | --- |
| `id` | network id |
| `name` | the node this invite is for; must be in `manifest.nodes` |
| `root_keys` | 1–8 keys; the manifest must be signed by one of them |
| `bootstrap` | 0–8 URIs with schemes `quic`, `tls`; they may carry `?key=<hex>` (no other query parameters), which is dialed with key pinning (section 7.4) |
| `manifest` | the signed manifest envelope (section 5.2), at most 60 KiB; `manifest.network.id == id` |
| `key` | optional: the node's private key seed. Present when the admin holds it (`keys/<name>.key` from `net add-node --generate-key`); absent for a node added with `--key HEX`, which supplies its key with `join --key` |

The manifest makes the joining node `active` at once and limits its links to member keys from the first start; a newer manifest reaches it by gossip. The whole plaintext, including the member list, is protected by the passphrase.

### 5.7. Local config

Described in section 8.

## 6. Protocols

### 6.1. Ext messages

A new session protocol type on top of ironwood. Changes to core are described in section 11, item 3.

- Bytes in the session: `typeSessionProto, typeProtoExt(=0x80), subtype(1 byte), body`.
- `body` is JSON. Exception: `ManifestData`, where the body is the raw envelope bytes.
- Maximum `body` size is 60 KiB. Larger messages are not sent; this is an error.
- **List messages are split.** `EndpointDigest`, `EndpointRecords` and `ObservedResp` are sent as several messages, each at most 60 KiB. The receiver processes each message independently; there is no reassembly. `EndpointGet` requests up to 64 keys; the response is split into as many `EndpointRecords` as needed (with records up to 6 KiB, at least 9 records per message).
- Only messages from keys currently allowed by `KeyFilter` are accepted. In `pending` all keys are allowed, but only subtypes `0x01–0x03` are processed.
- Rate limit: at most 50 ext messages per second from a single key; excess ones are dropped.
- From stage 6: core checks `KeyFilter` synchronously before touching the rate-limit map, and handlers run in a fixed pool of 8 workers with a queue of 256 messages; when the queue is full, messages are dropped (section 11, item 3).

| subtype | Name | body | Response |
| --- | --- | --- | --- |
| `0x01` | `ManifestHave` | `{"serial":N,"hash":"<hex sha256 of the envelope>"}` | — |
| `0x02` | `ManifestGet` | `{}` | `ManifestData` |
| `0x03` | `ManifestData` | raw envelope bytes | — |
| `0x10` | `EndpointDigest` | `{"r":[["<hex key>",seq],…]}` | — |
| `0x11` | `EndpointGet` | `{"keys":["<hex key>",…]}` (up to 64) | `EndpointRecords` |
| `0x12` | `EndpointRecords` | `{"r":[<envelope>,…]}` | — |
| `0x20` | `ObservedReq` | `{"n":<uint64 nonce>}` | `ObservedResp` |
| `0x21` | `ObservedResp` | `{"n":nonce,"a":["<host:port>",…],"t":["quic",…],"l":["<link-id>",…]}` | — |
| `0x30` | `PunchOffer` | `{"n":nonce,"c":["<ip:port>",…]}` | `PunchAnswer` |
| `0x31` | `PunchAnswer` | `{"n":nonce,"c":["<ip:port>",…]}` | — |

### 6.2. Manifest gossip

- **Sending `ManifestHave`:** to all neighbors (`GetPeers`, `Up=true`) when a link is established and every 60 s ± 10 s.
- **Receiving `ManifestHave`:** if the serial is greater than its own and `hash` is not in the rejected cache, send `ManifestGet` to this neighbor. At most one `ManifestGet` per serial per 10 s; on a 10 s timeout, ask another neighbor with the same serial.
- **Rejected cache:** hashes of rejected envelopes (up to 64, kept for 24 h, in memory). Such an envelope is not requested again.
- **`ManifestData` only on request.** The message is processed only if it is a response to its own `ManifestGet` sent to this neighbor no more than 10 s ago. Unsolicited `ManifestData` is dropped without parsing. This way a foreign key in `pending` cannot slip in an envelope (including to fake a missed rotation, section 7.1).
- **Receiving `ManifestData`:** verification per the rules of section 7.1.
  - If the manifest is accepted: save it, apply it and immediately send `ManifestHave` to all neighbors.
  - If rejected: log the reason (debug) and add the hash to the rejected cache. If the reason is a signature by an unknown key with a serial greater than the current one and the sender is a member of the current manifest, record it as the last missed rotation (section 7.1).
- **Publishing:** the admin API `publishManifest` verifies and accepts the manifest locally like a regular `ManifestData`, after which it propagates by itself. A node that joins by an invite pushes its manifest to a member before linking (section 6.7).
- **Expected propagation time** with tens of nodes: seconds (each hop is Have → Get → Data, about two RTTs); with losses, up to 1–2 min thanks to the periodic `ManifestHave`.

### 6.3. Endpoint record gossip

- **`EndpointDigest`:** every 60 s ± 10 s and when a link is established, the node sends neighbors the list of `(key, seq)` of all known records, including its own.
- **Receiving `EndpointDigest`:** for keys whose seq is greater than the known one, send `EndpointGet`.
- **Its own record** is regenerated when the set of endpoints changes (checked every 30 s), but no more often than once per 10 s, and is immediately sent to neighbors via `EndpointRecords` without a request.
- **Immediate forwarding.** A node that accepted a new record (per the rules of section 5.4, i.e. with `seq` greater than the known one) immediately forwards it via `EndpointRecords` to all neighbors except the one it was received from. An already known record (same or lower `seq`) is not forwarded, so forwarding dies out on its own. Forwarding is batched: records accepted within 200 ms are sent in one message (split at 60 KiB, section 6.1).
- **Reconciliation** (`EndpointDigest` every 60 s) remains a safety net: it catches up records lost during forwarding and nodes that were offline.
- **Expected propagation time** with tens of nodes: seconds after a record is issued; up to 30 s until an address change is detected (the period of checking its own set). In the worst case, with losses, up to 1–2 min thanks to reconciliation.
- **Record removal:** the record of a node excluded from the manifest is removed immediately.

### 6.4. Blind multicast beacons

- Group `[ff02::fd5a]:9001`. Socket with `SO_REUSEADDR`, as in upstream ([multicast_unix.go](src/multicast/multicast_unix.go)).
- Beacon key: `k_i = BLAKE2b-256("yggtail-beacon-v1" || root_key_i || id_bytes)` (`id_bytes` = the 3 bytes of the network id) for each trusted root key `i`.
- Packet: `nonce(24) || XChaCha20-Poly1305(k, nonce, plaintext = version(u16 BE = 1) || port(u16 BE), ad = "yggtail-beacon-v1" || id_bytes)`. That is 44 bytes, none of which is plaintext data.
- **Sending:** on each allowed interface with a link-local address. Interval and randomization as in upstream (`_announce`). If there are several trusted root keys, one beacon is sent per key.
- **Receiving:** packets from the machine's own addresses (any address of any of its interfaces) are dropped immediately: the beacon contains no key, so one's own beacon cannot be filtered out by key as in upstream ([multicast.go:431](src/multicast/multicast.go#L431)). Other packets are tried for decryption with each `k_i`. If decryption fails, the packet is silently dropped.
  - After successful decryption: if there is no link with this `fe80::…%iface` yet, call `CallPeer("tls://[fe80::x%iface]:port")` without a bound key; `KeyFilter` will do the check.
  - At most one attempt per source address per 10 s.
- **Replaying a beacon** from a foreign address only leads to a handshake with a non-participant, which `KeyFilter` will reject. Replay protection is not needed.
- **Beacon v2 (stage 6, task 6.4).** Plaintext becomes `version(u16 BE = 2) || port(u16 BE) || sender public key(32)`, the packet is 76 bytes. The receiver dials only if the key is in its manifest (or, without a manifest, any key) and dials `tls://[fe80::x%iface]:port?key=<hex>`. A replayed beacon now leads to a pinned dial that fails the authenticated handshake (section 11, item 10). Own beacons are also dropped by key. v1 beacons are ignored.
- **Known limitation.** The beacon key is derived from the public root key, which is known to all participants, invite holders and excluded nodes. They can decrypt beacons and see that there is a network participant on the LAN. They still cannot connect (`KeyFilter`), so this is accepted.
- **Duplicate links.** The peer's key is unknown before the handshake, so both nodes may call each other simultaneously, and two links will appear. Ironwood allows several links with the same key, so this is not an error, but the extra link is closed: after the handshake, the node with the **larger** key closes its **outgoing** links to that key if it already has an incoming link with it. The node with the smaller key closes nothing. As a result, the outgoing link of the node with the smaller key remains. linkmgr applies the same rule to any duplicates (section 7.4).
- **Link-local TLS listener** on the interface: as in upstream (`ListenLocal`).
- **Interfaces:** by default, all `up` interfaces with the multicast flag, except `exclude` from the config (section 8). If `include` is set, only interfaces from it are used.

### 6.5. External address (observed address)

- The node sends `ObservedReq` to each neighbor when a link is established and every 5 min.
- The neighbor responds with the addresses from which it sees links from this node: `PeerInfo.RemoteAddr` of all its links with the sender's key (section 11, item 6).
- The node collects responses per transport:
  - for `quic` links: the UDP address of the QUIC socket;
  - for `tls` links: the TCP address. It is used only as an endpoint candidate if the port matches the port of the `tls` listener and, from stage 6 (task 6.9), the same address is reported by at least two neighbors with different IPs.
- An optional parallel array `l` identifies each QUIC connection using the hex encoding of 16 bytes from the TLS exporter `EXPORTER-yggtail-observed-link-v1` with empty context. The receiver matches it to the live connection, local UDP socket and observer IP. TLS entries carry an empty ID. Legacy reports are accepted only when attribution is unambiguous.
- Senders split observations into independently usable messages of at most 128 rows and 60 KiB each. A receiver replaces the previous sample on the first valid response to a new nonce and merges subsequent chunks, including reordered or duplicate deliveries.
- **NAT type detection** per listening socket from UDP responses of at least two neighbors with different IPs:
  - all responses equal the local socket address → `none`;
  - external address and port are the same for all neighbors → `cone`;
  - ports differ → `symmetric`;
  - otherwise → `unknown`.
- External candidates for the endpoint record are described in section 6.5.1.

#### 6.5.1. Endpoint record composition

Sources in priority order. When the limit of 16 entries is exceeded, the last ones are dropped.

1. **`advertise`**: after expanding shorthands (section 8). Announced as is, except for the host filter.
2. **UPnP / NAT-PMP**: `quic://<external IP>:<external port>` and `tls://…` for each obtained mapping (section 7.6).
3. **Observed:**
   - `quic://<observed>` when `nat ∈ {none, cone}`;
   - `tls://<observed>` if the port matches the port of the `tls` listener.
4. **Local addresses of the `quic` and `tls` listeners:**
   - listener on a specific IP → that IP;
   - listener on `::` or `0.0.0.0` → addresses of all up interfaces except `lo`, `yggtail-*`, `docker*`, `veth*`, `br-*`, `virbr*`.
   - From interface addresses, the following are taken:
     - global unicast IPv4 and IPv6;
     - private IPv4 (RFC 1918, `100.64.0.0/10`) and IPv6 ULA, except the prefixes of the networks of this machine. They are needed by nodes behind the same NAT and on the same LAN.
   - Not taken:
     - temporary (privacy) and deprecated IPv6 addresses: they change often;
     - anything cut off by the host filter of section 5.4 (link-local, loopback, the prefixes of the networks of this machine, `200::/7`).
   - Within this group, global addresses come before private ones.

**Never included:**
- link-local addresses: L2 neighbors are found by multicast;
- addresses cut off by the host filter.

**Assembling the record.** Duplicates are removed. The set is rebuilt every 30 s and when interface addresses change. If the set changed, a new record is issued (section 6.3).

**Showing own endpoints** (task 6.17). Every time the set changes, the node logs it at `info`, one line per endpoint, as a ready bootstrap URI with its own key, its source and its scope, so the admin can copy it into `admin.hjson` (section 9.2):

```
endpoints changed (seq 1796292000123), bootstrap URIs:
  quic://203.0.113.5:23235?key=<hex>  source=observed  scope=public  nat=cone
  tls://vpn.example.com:443?key=<hex>  source=advertise  scope=public
  quic://192.168.1.10:23235?key=<hex>  source=local  scope=lan
```

- `source`: `advertise`, `upnp`, `observed` or `local` (section 6.5.1, items 1–4);
- `scope`: `public` for a global unicast IP or a DNS name, `lan` for a private IPv4 or ULA address. Only `public` URIs make sense in invites for other sites; `lan` ones help nodes in the same LAN;
- an empty set is logged as a warning: "no endpoints yet; other nodes cannot dial this node".

The same list is shown by `yggtail status` and returned by `getStatus` (field `endpoints`). Right after startup it may contain only `local` entries: observed addresses need answers from neighbors (section 6.5), UPnP needs the router (section 7.6).

### 6.6. Hole punching

**When.** linkmgr wants a direct link with node B (section 7.4), direct connection to all of B's endpoints failed, A has `nat.hole_punching = true`, B's endpoint record has `punch: true`, and `nat` ≠ `symmetric` for at least one of them. If B nevertheless receives a `PunchOffer` while hole punching is disabled (the record is stale), it silently ignores it, and A considers the attempt failed after a 10 s timeout.

**Candidate exchange.**
1. A sends B (via the session, i.e. along the existing path in the network) `PunchOffer{n, c}`. `c` is A's external UDP candidates (observed, UPnP) and its private LAN addresses with the QUIC socket port, at most 16 entries.
2. B responds with `PunchAnswer{n, c}` and immediately starts hole punching.
3. Each side filters the peer's candidates before sending probes or dialing: the host filter of section 5.4 and `PeerFilter` apply; from stage 6 (task 6.9), private and CGNAT candidates are used only if they lie in a prefix of one of our own interfaces. Excess entries beyond 16 are dropped.
4. A starts hole punching when it receives the response.

**Hole punching.**
- For 10 s, each side sends a probe packet every 100 ms from the **shared** QUIC UDP socket to each of the peer's candidates.
- Probe packet: `0x00 || "YTP1" || nonce(8)`. The first byte is `0x00` (QUIC bit `0x40` is cleared), so quic-go hands the packet to `Transport.ReadNonQUICPacket` rather than to the QUIC stack.
- The side with the smaller public key (byte comparison) is the **client**. 200 ms after hole punching starts, the client calls `CallPeer("quic://<candidate>?key=<hex B>")` in parallel for each candidate; the first successful link wins. The other side only sends probe packets; its QUIC listener accepts the connection the usual way.

**Limits.**
- At most one hole punching attempt with a given node at a time, and no more often than one attempt per 2 min per pair (backing off up to 30 min on repeated failures).
- Failure is normal: traffic goes via relaying through the network.

### 6.7. Manifest push before linking

A node that holds a newer manifest than the network (typically a node that has just joined by an invite, section 9.3) delivers it itself, so adding a node needs no `net publish` (task 6.20; section 15, item 73). A link cannot be used for this: members reject the new key in `KeyFilter`, and a link would make the stranger part of ironwood routing. The push therefore runs on a separate short connection that never becomes a link.

**Transport.** The same `quic` and `tls` listeners and ports, with the ALPN protocol `yggtail-manifest-v1` instead of the link protocol (section 11, item 12). It passes through SNI passthrough proxies unchanged (section 7.5).

**Exchange.**
1. The client opens a TLS or QUIC connection with ALPN `yggtail-manifest-v1` and checks that the server's certificate is self-signed with the expected node key (the upstream certificate is generated from the node key, so the TLS handshake proves key possession).
2. The client sends `len(u32 BE) || envelope`, the raw manifest envelope (section 5.2), at most 60 KiB.
3. The server answers one byte and closes: `0` accepted, `1` not newer (its serial is ≥), `2` rejected (signature, id, schema, size).

**Server rules.**
- The envelope is verified and accepted exactly like `ManifestData` (section 7.1): signed by a currently trusted root key, matching id, higher serial. The signature is checked before the payload is parsed.
- An accepted manifest is applied and announced by gossip (`ManifestHave`) as usual; the pusher's key, now a member, can link.
- A rejected envelope goes to the rejected cache (section 6.2). It is never recorded as a missed rotation: the sender is not a member (section 7.1, finding L6).
- Limits: read timeout 10 s, at most 4 concurrent pushes, at most one push per source IP per 10 s; excess connections are closed without reading.
- Nothing else is accepted or answered on this protocol. The server reveals only the one-byte verdict.

**Client rules.**
- A node pushes only while it has no links, and only to a destination whose key it knows and which is a member of its own manifest: a bootstrap hint with `?key=` or an endpoint from an endpoint record. An unpinned hint never gets a push, because the manifest lists the members and would leak to whoever holds the address.
- Before dialing such a destination, the node pushes its current manifest once per (destination key, serial); then it dials as usual (section 7.4). A verdict `0` or `1` is logged at `debug`, `2` at `warn`.
- A push failure (timeout, wrong certificate key, verdict `2`) does not block dialing.

**Effect.** The node that joins with an invite carries the manifest that contains it into the network. `net publish` remains for changes that no joining node carries: removals and edits of ACL, tags, domains or DNS. It uses the same push from the admin machine (see "Admin push" below). A newer manifest still spreads through gossip in all cases.

**Admin push** (`net publish`, task 6.21). The admin machine is a push client without being a node: it pushes `network.signed` to each URI with `?key=` from `bootstrap` in `admin.hjson` (or from `--to`), checks the server certificate key against the pinned key, and uses a fresh ephemeral TLS key of its own (the server does not care who pushes). Unpinned URIs are skipped with a warning. Destinations are tried in parallel, at most 8 at a time, 10 s each.

## 7. Subsystems

### 7.1. Trust and manifest acceptance (`src/yt/trust`)

A manifest M (envelope) is accepted if all of the following conditions hold:
1. The envelope parses, and the payload passes schema validation (section 5.3).
2. At least one signature is made with a key from the **current** trusted keys `trust.root_keys` and is valid.
3. `M.network.id == trust.id`.
4. `M.network.serial >` the serial of the currently accepted manifest (if there is one).

After acceptance:
- `trust.root_keys := M.root_keys`.
- `trust.json` and `manifest.signed` are written atomically, in this order.
- The new manifest is applied to all subsystems: `KeyFilter`, closing links with excluded nodes, ACL, DNS, beacon, endpoints.

**There is no TOFU.** `trust.json` is created only by the `join` command from an invite (or replaced by `trust reset`), so a node always has trusted root keys from the very start. A manifest signed by an unknown key is never accepted.

**Root rotation** (a procedure for the admin, documented in the README):
1. Sign with the old key a manifest with `root_keys` = old + new.
2. Wait.
3. Sign with the new key a manifest with `root_keys` = only new.

**Missed rotation.** A node that slept through step 1 rejects the manifest of step 3 (unknown signer) and stays on the old one. It records the last such envelope: serial, signer fingerprints, sender name and time, but only if the sender is a member of the current manifest and the serial is greater than the current one (never without a manifest). `status` shows it ("a newer manifest signed by an unknown key was seen; if a root rotation happened, run `yggtail trust reset`"), and the log gets one warning per new serial. The record is cleared when a manifest with a greater or equal serial is accepted. There is no separate state, threshold or timer. The node is repaired with `yggtail trust reset`.

**Multiple admins.** There can be several root keys, but the source of truth is a single `network.hjson` file. There is no synchronization between copies: if two admins each sign their own copy, the manifest with the larger serial is applied, and the changes of the second are lost. The recommendation: keep `network.hjson` and `admin.hjson` under version control and pull before every change; never put `root.key`, `keys/` or `*.invite` there (they hold private keys). Each admin has an own root key listed in `root_keys`, so root keys are never shared between admins. This is a known limitation.

### 7.2. Membership and filters

- **`KeyFilter(key, dir)`** — a callback in core (section 11, item 1), called for all links, including multicast.
  - `active`: allowed if `key ∈ manifest.nodes` and `key ≠ own`.
  - `pending`: outgoing allowed to everyone, incoming forbidden.
  - `pending` from stage 6: if a manifest is stored (an excluded node, or a node whose own key is not yet in it), outgoing only to member keys of that manifest, and `ManifestGet` is answered only for them. Without a stored manifest (since invite files, only after `trust reset --root`, which deletes it), outgoing to everyone; such a node has nothing to leak and relies on pinned bootstrap hints against eclipse.
  - Inbound links are limited to 4 per key (section 11, item 1).
- **Closing links.** When the manifest changes, the node closes all links with keys that are no longer allowed (`CloseLinksTo`, section 11, item 5). Before closing, the excluded node receives the new manifest; otherwise it would not learn of its exclusion and would not move to `pending`:
  1. `KeyFilter` immediately stops admitting new links with the excluded key K.
  2. Existing links with K are kept for up to 10 s. The node sends K a `ManifestHave` and answers its `ManifestGet`. This is the only ext message processed from K during this period.
  3. After sending `ManifestData` (or after 10 s if there was no request) — `CloseLinksTo(K)`.
- **`PeerFilter(ip)`** (outgoing connections, upstream mechanism). Forbidden:
  - the prefixes of all yggtail networks of this machine (section 7.3);
  - `200::/7`;
  - loopback;
  - unspecified;
  - multicast.

  Private LAN addresses are allowed.
- **ipv6rwc** (section 11, item 4):
  - incoming packets from keys not in the manifest are dropped;
  - the destination address and subnet are mapped to a key via the manifest, without a network lookup by partial key;
  - packets to addresses in the network prefix that are not in the manifest are dropped.

### 7.3. Addressing and prefix

Address scheme v2 (stage 6, task 6.15; section 15, item 57). Addresses are mapped to keys only through the manifest (section 7.2), so key bits in an address serve uniqueness, not security. There is no "leading ones" byte and no fixed marker byte.

```
 8 bits  24 bits       4 bits  92 bits
 fd    : <network id> : <type> : <hash bits>

 type 0 → node address    fdNN:NNNN:0xxx:xxxx:xxxx:xxxx:xxxx:xxxx   /128
 type 1 → node subnet     fdNN:NNNN:1xxx:xxxx::/64                  (28 hash bits)
 type 2–f reserved, dropped
 whole network            fdNN:NNNN::/32
```

- **Network id:** 24 bits, written as 6 lowercase hex characters. `net init` picks it at random (RFC 4193 style), `--id` sets it explicitly. 16.7 million values: two independently created networks practically never collide.
- **Hash bits:** `h = BLAKE2b-256("yggtail-addr-v1" || public key)`. The node address takes the first 92 bits of `h` after the type nibble; the subnet takes the first 28 bits of `h`. The derivation is one-way; the key is never recovered from an address.
- **Example** (network `a1b2c3`, node `nas`): address `fda1:b2c3:0f3e:91c4:7a2d:5b18:c6e0:4d97`, subnet `fda1:b2c3:1f3e:91c4::/64`.
- **Collisions** are checked by `net sign` (section 5.3): two nodes with the same address (92 bits, practically never) or the same subnet (28 bits, about 1 in 10 000 at 250 nodes) are an error; the admin regenerates one of the keys.
- **Process scope:** `address.SetNetwork(id)` (section 11, item 7) is called once per process before core is created; a repeated call panics. It switches core, ipv6rwc and tun to this scheme. Without the call, upstream behavior (`200::/7`) is unchanged.
- **Pure functions** `address.NodeAddr(id, key)`, `address.NodeSubnet(id, key)` and `address.NetworkPrefix(id)` are used by `src/yt/*` (manifest, ACL, DNS, CLI), so their unit tests work with any ids in one process and do not touch the process scope. For `address` tests there is `resetNetworkForTest()` in `export_test.go`; tests do not depend on run order (`-shuffle on`, `-count=2`).
- **Prefixes of this machine's networks:** the prefixes of all instances found in `/var/lib/yggtail/*/trust.json`. Filters that keep overlay addresses out of the underlay (`PeerFilter`, the endpoint host filter, `nameservers`, DNS loop detection) use this set plus `200::/7`.
- **tun:**
  - name `tun.name` from the config, default `yggtail-<id>` (`yggtail-a1b2c3`, 14 characters). Everywhere below (`iifname` in nft, `resolvectl`) the **actual** name is substituted; in the text it is denoted `<tun>`;
  - the node address with mask `/32`, i.e. a route to `fd<id>::/32`;
  - MTU from the config.
- **Prefix conflict.** If the route `fd<id>::/32` or a part of it already exists on another interface, `run` exits with an error.
- **Subnet behind a node (subnet router).** The node's `/64` is routed to it by every member (ipv6rwc, section 7.2) and filtered by the `fwd_ygg` chain (section 7.7); access is opened with `subnet:` selectors. yggtail does not configure the LAN side; the README documents it as an admin procedure:
  - on the router node: `net.ipv6.conf.all.forwarding=1` and the subnet address (for example `<subnet>::1/64`) on the LAN interface;
  - LAN hosts get addresses from the `/64` (radvd, `dnsmasq --enable-ra`, or static) and a route to `fd<id>::/32` via the router; the router advertises it as a route (RA Route Information, RFC 4191) or the hosts get it statically;
  - packets from the LAN leave through tun with a source address in the node's subnet, which ipv6rwc accepts as its own (upstream behavior).
  - IPv4 subnets are out of scope (section 1.3).
- **Reverse DNS zones** (section 7.8): `0.<id nibbles reversed>.d.f.ip6.arpa` for node addresses and `1.<…>` for subnets. For `a1b2c3`: `0.3.c.2.b.1.a.d.f.ip6.arpa` and `1.3.c.2.b.1.a.d.f.ip6.arpa`.
- **Default port:** `0x5a00 + <last byte of id>` (for `a1b2c3`: `0x5ac3` = `23235`). Two instances on one machine with the same last byte collide; `run` exits with an error and the admin sets `listen`.

### 7.4. Link manager (`src/yt/linkmgr`)

A loop every 5 s plus immediate reaction to events (new manifest, new record, loss of a link).

1. **Persistent links.** The target is `links.persistent` links (default 3).
   - Multicast links are counted.
   - Candidates are nodes whose endpoint record contains a public address: a global unicast IP or a DNS name.
   - Candidate order:
     1. nodes with measured latency (`PeerInfo.Latency`), ascending;
     2. nodes without measurements, in random order.
   - Every 10 min, if there is a candidate whose latency is more than 30 % lower than that of the worst current persistent link, the worst link is replaced.
2. **On-demand direct links.**
   - Every 10 s the node reads `GetSessions`. A session with key K whose `RXBytes + TXBytes` grew over the last interval, when there is no direct link with K, spawns a "direct link to K" task.
   - Order of attempts: endpoints of K (item 3), then hole punching (section 6.6).
   - A direct link is closed if the session's traffic does not grow for longer than `links.direct_idle_timeout` and K is not among the persistent ones.
3. **Transport selection (happy eyeballs).**
   - Endpoints are sorted:
     1. IPs from the same subnet as one of the addresses of our interfaces;
     2. `quic`;
     3. `tls` (started after 250 ms).
   - An endpoint that succeeded in `peers.cache` is tried first.
   - The first successful connection wins; the rest are cancelled.
   - All attempts are made via `CallPeer` with `?key=<hex K>` in the URI (key pinning).
4. **Retries.**
   - For each endpoint the pause doubles after each failure: 1 s, 2 s, … up to 5 min. Success resets the pause.
   - No more than 8 connection attempts at the same time.
5. **Bootstrap.**
   - URIs from `peers.cache.bootstrap` (from `--bootstrap`, `yggtail connect` and the invite) are tried without key pinning, with the same retry logic. From stage 6 a hint may carry `?key=<hex>` and is then dialed pinned. A node that joined by an invite file already has a manifest, so `KeyFilter` admits only members even on an unpinned dial.
   - They are used only when the node has no links at all: constantly in `pending`, in `active` — when all links are lost.
   - In stages 1–2 there is no linkmgr yet; this function is performed by the simplified bootstrap dialer from task 1.7.
   - Before dialing a destination with a known member key (a pinned hint or an endpoint record) while it has no links, the node pushes its manifest there (section 6.7).
6. **Duplicates.** If there is more than one link with the same key, the rule from section 6.4 applies: the node with the larger key closes its outgoing links if an incoming one exists.

### 7.5. Transports and listeners

- **The `listen` config** is a list of strings, with the same syntax as `advertise` (section 8). An element is either a full listener URI or a shorthand:

  | Entry | Expands to |
  | --- | --- |
  | `"quic://[::]:443"`, `"tls://0.0.0.0:443"` | exactly this listener |
  | `"<address>"`, e.g. `"192.168.1.10"`, `"::"` | `quic://<address>:<default port>` and `tls://<address>:<default port>` |
  | `"<address>:<port>"`, e.g. `"[::]:443"`, `"0.0.0.0:443"` | `quic://<address>:<port>` and `tls://<address>:<port>` |

  - The default port is `0x5a00 + <last byte of id>` (section 7.3).
  - An empty list (the default) is the same as `["::"]`, i.e. `quic://[::]:<port>` and `tls://[::]:<port>`.
  - Allowed schemes for a full URI are `quic` and `tls`.
- **Address `::`** is a dual-stack socket (IPv4 and IPv6). If it could not be opened (`bindv6only=1` or IPv6 disabled), `0.0.0.0` with the same port is opened in addition or instead.
- **Behind a reverse proxy: `tls` with SNI passthrough** (stage 6, task 6.0). WebSocket is not supported. To share port 443 with a web server, the proxy routes the TCP stream by SNI without terminating TLS: nginx `stream` + `ssl_preread`, HAProxy `mode tcp` + `req.ssl_sni`, Traefik `HostSNI`, Caddy layer4. TLS ends on the node, so the link handshake keeps its channel binding (section 11, item 10) and nothing goes in plaintext between the proxy and the node.
  - The node listens on `tls://<address>:<port>` as usual; the proxy forwards `vpn.example.com:443` there.
  - Externally the node advertises `tls://vpn.example.com:443` via `advertise`. The dialer sends the URI host as SNI (upstream behavior), so the advertised host must be a DNS name, not an IP. `?sni=` is not accepted in endpoints.
  - QUIC is not proxied; a UDP port is forwarded directly or `quic` is simply not advertised.
  - PROXY protocol is not supported. Links accepted via the proxy show the proxy's address as `RemoteAddr`; observed-address reports for them are filtered by the existing rules (host filter, TLS port match, ≥ 2 observer IPs, section 6.5). This is a known limitation.
  - The README gives nginx and HAProxy recipes.
- **Forbidden schemes.** `tcp`, `ws`, `wss`, `socks` and `sockstls` are rejected everywhere: in the config (`listen`, `advertise`), in `--bootstrap`, `connect`, invites and endpoint records. `tcp` and `ws` reveal the node key in a plaintext handshake; `wss` is replaced by `tls` with SNI passthrough. An endpoint with a forbidden scheme is dropped from a received record (section 5.4).
- **QUIC on a shared UDP socket** (section 11, item 2): one `quic.Transport` per bind address; both `Listen` and all outgoing `Dial`s go through it, as well as probe packets and reading of non-QUIC packets. Outgoing QUIC uses the transport of its own address family.
- **Proxies are not supported.** Neither a config parameter nor environment variables (`ALL_PROXY`, `NO_PROXY`): all outgoing links go directly. The `socks` and `sockstls` schemes are rejected everywhere, like `tcp`. The only upstream dialer that reads proxy environment variables is the wss one, and yggtail never dials `wss`.

### 7.6. NAT: UPnP / NAT-PMP (`src/yt/natt`)

- With `nat.upnp = true`, at startup and every 20 min the node:
  1. looks for an IGD (`goupnp`: WANIPConnection1/2, WANPPPConnection1) with a 3 s timeout;
  2. for each `quic` listener with port P requests a UDP mapping `external = P → internal = <our LAN IP>:P` with a 3600 s lease and description `yggtail-<id>`;
  3. if the port is taken — tries `P + 1 … + 9`, then `AddAnyPortMapping` (IGDv2);
  4. if no IGD is found — tries NAT-PMP on the default gateway.
- A successful mapping yields a candidate `quic://<external IP>:<external port>`.
- **Validation (stage 6, task 6.8).** An IGD or NAT-PMP responder is used only if its address is the gateway of the default route; the IGD `Location` URL must point to the same host. The external IP must be public unicast (not RFC 1918, CGNAT, loopback, link-local, documentation or reserved). The candidate is published only after at least one member has observed this external IP (section 6.5); the port may differ.
- On shutdown the mapping is removed.
- A TCP mapping for `tls` is done the same way, with a separate request.

### 7.7. ACL (`src/yt/acl`)

#### Grammar

```
selector = "*" | name | "tag:" tag | "subnet:*" | "subnet:" name | "subnet:tag:" tag
port     = "*" | "icmp" | proto "/*" | proto "/" N | proto "/" N "-" M     ; proto = tcp|udp, 1 ≤ N ≤ M ≤ 65535
```

#### Semantics

- **Allow rules only**; order does not matter.
- **The `acl` field is mandatory.** Only what is allowed by rules is allowed; an empty array means everything is denied. "Allow everything" is written explicitly: `{ from: ["*"], to: ["*", "subnet:*"], ports: ["*"] }`. `net init` creates a manifest with the rule `{ from: ["*"], to: ["*"], ports: ["*"] }` — access to nodes, but not to the subnets behind them.
- **The receiver filters.** Node N applies a rule if:
  - `to` contains `*`, `N`, or `tag:t` where N has tag t — the rule applies to traffic **to the address of N** (input chain);
  - `to` contains `subnet:*`, `subnet:N` or `subnet:tag:t` where N has tag t — the rule applies to traffic **into the subnet of N** (forward chain).

  The `*` selector in `to` does not include subnets.
- **`from` expands to a set of addresses:**
  - `*` → addresses of all nodes;
  - name → node address (`/128`);
  - `tag:t` → addresses of nodes with the tag;
  - `subnet:…` → `/64` subnets (`subnet:*` — subnets of all nodes).
- **`icmp`** — ICMPv6 echo-request.
- **Always allowed** (regardless of rules):
  - `ct state established,related`;
  - ICMPv6 packet-too-big, destination-unreachable, time-exceeded, parameter-problem.
- **Destination is always explicit.** Every accept rule in `in_ygg` matches `ip6 daddr <node address>/128`, every accept rule in `fwd_ygg` matches `ip6 daddr <node subnet>/64`. Traffic arriving from tun for any other address of the machine (LAN addresses, Docker networks, other instances) is dropped even when the source is allowed.
- **The node address only through tun** (from stage 7, task 7.1). The `input` chain of both tables drops `iifname != { "lo", <tun> } ip6 daddr <node address>` before the jump to `in_ygg`, so the weak host model of Linux cannot deliver LAN or other-instance traffic to the node address around the ACL. The node subnet is not matched: on a subnet router its addresses may live on the LAN side.
- **Always forbidden:**
  - `ct state invalid`;
  - new TCP connections without SYN (`tcp flags & (syn|ack|fin|rst) != syn ct state new drop`) in `in_ygg`, `fwd_ygg` and on traffic leaving through tun (`output` and `forward` with `oifname <tun>`, section 15, item 43): after a conntrack flush a connection cannot be "picked up" mid-stream, including in the reverse direction, for example by a server keepalive;
  - TCP and UDP to the DNS resolver port on the node address (the resolver is only for the local machine, section 7.8). The port is the actual resolver port from `dns.listen` (53 or `auto:<port>`), the destination address is only the node address. With `dns.enabled: false` the rule is not generated, and port 53 on the node can be opened to the network with an ordinary ACL rule (for example, your own DNS server listed in `network.nameservers`).

#### nftables generation

Table `inet yggtail_<id>`. Example for node `nas` of network `"a1b2c3"` (tag `server`) and the rules from the examples below. Rules 1, 2, 3, 4, 5 and 10 apply to `nas`; rules 6–9 do not concern it. This example is the golden file for task 2.2.

The script below is what is fed to `nft -f -` (see "Application"). Node addresses in the sets are shortened to `<admin1>`, `<laptop>` and so on; `<nas>` is `fda1:b2c3:0f3e:91c4:7a2d:5b18:c6e0:4d97`, the subnet of `router` is `fda1:b2c3:1333:4444::/64`. The golden file (`src/yt/acl/testdata/active.nft`) contains real addresses for test keys.

```
add table inet yggtail_a1b2c3
delete table inet yggtail_a1b2c3
table inet yggtail_a1b2c3 {
 set r1_src { type ipv6_addr; flags interval; auto-merge; elements = { <admin1>, <admin2> } }
 set r2_src { type ipv6_addr; flags interval; auto-merge; elements = { <all node addresses> } }
 set r3_src { type ipv6_addr; flags interval; auto-merge; elements = { <all node addresses> } }
 set r4_src { type ipv6_addr; flags interval; auto-merge; elements = { <laptop> } }
 set r5_src { type ipv6_addr; flags interval; auto-merge; elements = { <monitor> } }
 set r10_src { type ipv6_addr; flags interval; auto-merge; elements = { fda1:b2c3:1333:4444::/64 } }
 chain input { type filter hook input priority filter; policy accept; iifname != { "lo", "yggtail-a1b2c3" } ip6 daddr <nas> drop; iifname "yggtail-a1b2c3" jump in_ygg; }
 chain forward { type filter hook forward priority filter; policy accept; iifname "yggtail-a1b2c3" jump fwd_ygg; oifname "yggtail-a1b2c3" tcp flags & (syn|ack|fin|rst) != syn ct state new drop; }
 chain output { type filter hook output priority filter; policy accept; oifname "yggtail-a1b2c3" tcp flags & (syn|ack|fin|rst) != syn ct state new drop; }
 chain in_ygg {
  ip6 daddr <nas> meta l4proto { tcp, udp } th dport 53 drop
  ct state invalid drop
  tcp flags & (syn|ack|fin|rst) != syn ct state new drop
  ct state established,related accept
  icmpv6 type { packet-too-big, destination-unreachable, time-exceeded, parameter-problem } accept
  ip6 daddr <nas>/128 ip6 saddr @r1_src accept comment "acl[0]"
  ip6 daddr <nas>/128 ip6 saddr @r2_src icmpv6 type echo-request accept comment "acl[1]"
  ip6 daddr <nas>/128 ip6 saddr @r3_src tcp dport 80 accept comment "acl[2]"
  ip6 daddr <nas>/128 ip6 saddr @r3_src tcp dport 443 accept comment "acl[2]"
  ip6 daddr <nas>/128 ip6 saddr @r3_src tcp dport 22 accept comment "acl[2]"
  ip6 daddr <nas>/128 ip6 saddr @r4_src tcp dport 445 accept comment "acl[3]"
  ip6 daddr <nas>/128 ip6 saddr @r5_src tcp dport 9100 accept comment "acl[4]"
  ip6 daddr <nas>/128 ip6 saddr @r10_src tcp dport 22 accept comment "acl[9]"
  drop
 }
 chain fwd_ygg {
  ct state invalid drop
  tcp flags & (syn|ack|fin|rst) != syn ct state new drop
  ct state established,related accept
  icmpv6 type { packet-too-big, destination-unreachable, time-exceeded, parameter-problem } accept
  drop
 }
}
```

Generation rules:
- Set names are `r<rule index + 1>_src`; each applicable rule has its own set, even if its contents match another's. A set is generated if the rule applies to the node address or to its subnet. `auto-merge` lets overlapping elements (an address inside a `subnet:` prefix) coexist.
- One accept line per port entry, in the order of `ports`; each line carries `comment "acl[<index>]"`. Port entries map as: `*` → no match, `icmp` → `icmpv6 type echo-request`, `tcp/*` / `udp/*` → `meta l4proto tcp|udp`, `tcp/N` → `tcp dport N`, `tcp/N-M` → `tcp dport N-M`.
- Accept lines for the node address go to `in_ygg`, for the subnet to `fwd_ygg`, each with its `ip6 daddr` match.
- In place of `yggtail-a1b2c3` in `iifname` and `oifname`, the actual tun name is substituted.
- The DNS rule (`ip6 daddr <node address> … th dport <port> drop`) is the first line of `in_ygg`; it uses the actual node address and resolver port and is generated only with `dns.enabled: true`.
- A rule with an empty `from` set is not generated.
- The "deny-all" table (startup, `pending`, failed apply): the same table without sets and accept rules, i.e. the `input`, `forward` and `output` chains, the DNS rule, the invalid/non-SYN/established/ICMPv6 lines and `drop` (golden file `src/yt/acl/testdata/pending.nft`).

#### Application

- The script is fed to `nft -f -` as a single transaction: `add table inet yggtail_a1b2c3` + `delete table inet yggtail_a1b2c3` + the table definition. This makes the replacement atomic.
- An `nft` error, an ACL compile error or a failed conntrack revocation → the node installs the deny-all table (never keeps a possibly wider previous one), logs the error, retries every minute, `status` shows `acl: error` (task 6.11).
- **Revoking already open connections.** After each application of a new table, the node iterates over conntrack entries whose original direction came from the network (source in `fd<id>::/32`, destination the node address or its subnet). For each entry the same function as `acl check` computes the decision for (source, destination, protocol, destination port). Forbidden entries are deleted (`netlink.ConntrackDeleteFilter`), allowed ones remain. Such a TCP connection will not come back up: the "new TCP only with SYN" rule prevents creating an entry mid-stream.
- **Known limitation for UDP.** If, after the entry is deleted, an application on the node itself keeps sending UDP packets to the former peer, a new entry appears in the outgoing direction, and the peer's replies pass as `established`. The flow stops when the application stops sending. This cannot be distinguished from the node's legitimate outgoing UDP traffic.
- On shutdown the table is deleted (after tun is brought down, section 4.3).
- `firewall: "none"` — the table is not created; a warning is written to the log and `status`. The DNS resolver in this mode, too, answers only its own machine (section 7.8).

#### Rule examples (for documentation and tests)

```hjson
{
  acl: [
    # 1. Admins anywhere and any way.
    { from: ["tag:admin"], to: ["*"], ports: ["*"] }
    # 2. Everyone pings everyone.
    { from: ["*"], to: ["*"], ports: ["icmp"] }
    # 3. Web and SSH on servers are available to all members.
    { from: ["*"], to: ["tag:server"], ports: ["tcp/80", "tcp/443", "tcp/22"] }
    # 4. One node to one node: the laptop mounts SMB from nas.
    { from: ["laptop"], to: ["nas"], ports: ["tcp/445"] }
    # 5. Monitoring: Prometheus scrapes metrics from all nodes.
    { from: ["monitor"], to: ["*"], ports: ["tcp/9100"] }
    # 6. The cluster sees all of itself.
    { from: ["tag:k8s"], to: ["tag:k8s"], ports: ["*"] }
    # 7. A port range for developers.
    { from: ["tag:dev"], to: ["tag:devbox"], ports: ["tcp/3000-3999", "udp/5353"] }
    # 8. Guests only to the media server (and ping via rule 2).
    { from: ["tag:guest"], to: ["media"], ports: ["tcp/8096"] }
    # 9. Access to the home LAN behind the router.
    { from: ["tag:admin", "tag:family"], to: ["subnet:router"], ports: ["*"] }
    # 10. Devices from the LAN behind the router reach nas.
    { from: ["subnet:router"], to: ["nas"], ports: ["tcp/22"] }
  ]
}
```

#### `acl check`

`yggtail acl check <from> <to> <port>` computes the decision from the manifest without nftables.
- `<from>` and `<to>` are a node name, an IPv6 address or `subnet:name`.
- `<port>` uses the port grammar above, normally `icmp`, `tcp/N` or `udp/N`; a range is a usage error.
- The answer is `allow (acl[3])` or `deny`. Exit code 0 or 1 respectively.
- The evaluation logic is the same function used during compilation (one implementation).

### 7.8. DNS (`src/yt/dns`)

Reworked in stage 6 (task 6.13): no regular expressions, no `all` mode, upstream from the manifest or a local override (section 15, item 54).

**Server.**
- UDP and TCP, `miekg/dns`.
- The address is always the node address on tun: `dns.listen: "auto"` = `[<node address>]:53`, `"auto:<port>"` — a different port.
  - **Why not loopback.** resolved sends queries to an interface's DNS server through a socket bound to that interface. A server on `127.x` behind the tun interface is unreachable that way, so the resolver listens on the tun's own address. The node address is derived from the node key and never changes, so it can be written into `/etc/resolv.conf` once.
  - **Only for its own machine.** The resolver forwards queries, so it must not be an open resolver: it answers only queries from this machine's addresses (the node address and other local addresses) and silently drops the rest. This also works with `firewall: "none"`. The ACL table additionally closes the resolver port to the network.
  - **Port conflict.** If the machine already has a DNS server listening on `[::]:53` (dnsmasq, unbound, Pi-hole), binding will fail. In that case — an error in the log and `status` with a hint to set `dns.listen: "auto:5353"` (resolved supports a DNS server with a port; `/etc/resolv.conf` does not).
- It starts after tun is brought up.

**Name matching.** The name is lowercased and the trailing dot is dropped. An exact name matches only itself; a wildcard `*.<suffix>` matches names with at least one label before the suffix, not the suffix itself. Order of checks:
1. `<name>.<base_domain>`;
2. exact names from `domains`;
3. wildcards: from `domains` and the automatic `*.<name>.<base_domain>`. The longest suffix wins.

`net sign` guarantees that the result is unambiguous (section 5.3).

**Answers.**

| Query | Answer |
| --- | --- |
| matched, type AAAA | node address, TTL 60, AA flag |
| matched, other type (A, MX, …) | NOERROR with no records (NODATA), AA |
| not matched, but name inside `base_domain` | NXDOMAIN, AA, not forwarded |
| PTR for a node address or subnet (`ip6.arpa` inside `fd<id>::/32`, types 0 and 1) | `<name>.<base_domain>.`, TTL 60 |
| PTR inside `fd<id>::/32`, but not of a node | NXDOMAIN, AA, not forwarded |
| SOA for `base_domain` or a reverse zone | the synthetic SOA below, AA |
| everything else, including non-matching names under an exact name or a wildcard suffix (`x.git.example.com`, `media.home`) | forwarded upstream |

**Synthetic SOA.** The resolver is authoritative for three zones: `base_domain` and the two reverse zones of the network (section 7.3). NXDOMAIN and NODATA answers inside them carry the zone's SOA in the authority section, so resolvers may cache them (RFC 2308):

```
<zone>. 60 IN SOA <zone>. hostmaster.<zone>. <manifest serial mod 2^32> 3600 600 86400 60
```

For names from `domains` (`git.example.com`, `*.media.home`) the node is not authoritative for the parent zone: NODATA there has no SOA and is not cached.

**Upstream.**
- **The server list:** `dns.nameservers` from the local config if it is not empty, otherwise `network.nameservers` from the current manifest. The local list replaces the network list; they are not merged. Elements are IP addresses, `IP:port` or `[IPv6]:port`; there are no keywords. Duplicates are removed.
- If the list is empty, there is no forwarding: the answer is SERVFAIL. With `dns.system: "resolved"` this concerns only non-matching names under the network's routing domains; otherwise it concerns all external names, so the log and `status` warn about it, and `"resolv.conf"` refuses to take over the file.
- Forwarding:
  - the query is sent over UDP; on the TC flag it is retried over TCP;
  - timeout of 2 s per server, servers are tried in turn;
  - EDNS0 is forwarded as is;
  - if all servers fail — SERVFAIL.
- There is no cache: systemd-resolved or the client does the caching.
- An upstream server that is one of this machine's own addresses would loop; it is skipped with a warning in the log and `status`.

**Connecting the machine's DNS** is set by `dns.system` (section 8). The resolver itself does not depend on it: it answers any query from its own machine that arrives; the setting only determines which of the machine's queries reach it.

**`dns.enabled: false`:** the resolver is not started, `dns.system` is ignored (nothing is registered in resolved, `/etc/resolv.conf` is not touched), the ACL has no DNS drop rule (section 7.7), and `status` reports that the resolver is not running. Network names then resolve only through a resolver the user runs.

| `dns.system` | What goes to the resolver | If the node is stopped or hung |
| --- | --- | --- |
| `"resolved"` (default) | network domains and reverse zones (split DNS) | network names fail, the rest works |
| `"resolv.conf"` | everything | all DNS on the machine fails until the file is restored |
| `"off"` | whatever the user routes there | depends on the user's setup |

`join` writes `"resolved"` into a new config if systemd-resolved is found, otherwise `"off"`. `"resolv.conf"` is only enabled explicitly.

#### `"resolved"`: integration with systemd-resolved (via `resolvectl`)

**How resolved chooses where to send a query** (verified by task 2.0): the routing domains of all interfaces are compared with the name, and the query goes **only** to the interfaces with the longest match. If nothing matches, the query goes to the interfaces with `default-route yes`. Routing domains are always suffixes: `~git.example.com` also sends `x.git.example.com` to the resolver, which forwards it upstream.

**Registration** (`<tun>` is the actual interface name):
- `resolvectl dns <tun> <resolver address>`.
- `resolvectl domain <tun> <list>`:
  - `~<base_domain>`;
  - `~<name>` for each exact name from `domains` of all nodes;
  - `~<suffix>` for each wildcard (`*.media.home` → `~media.home`);
  - the two reverse zones of the network (section 7.3): node addresses and subnets. For id `a1b2c3`: `~0.3.c.2.b.1.a.d.f.ip6.arpa` and `~1.3.c.2.b.1.a.d.f.ip6.arpa`.
- `resolvectl default-route <tun> no`: the machine's other DNS never goes through the node.
- On each new manifest the list is recomputed and registered again.
- When DNS stops and on transition to `pending` — `resolvectl revert <tun>`.
- `resolvectl` is missing or resolved is not running — a warning in the log and `status` with a hint to choose another mode; the server works.

#### `"resolv.conf"`: the node owns `/etc/resolv.conf`

All of the machine's DNS goes through the node, with no fallback server (as Tailscale's direct mode).

**Taking over** happens in `active`, after the resolver has started:
1. The current content of `/etc/resolv.conf` is copied to `/var/lib/yggtail/<id>/resolv.conf.orig` (atomic write).
2. `/etc/resolv.conf` is rewritten in place (truncate and write, not rename), so the sandbox only needs write access to this one file (task 6.12):

   ```
   # Generated by yggtail (network a1b2c3). Do not edit: restored when the node stops.
   # Original: /var/lib/yggtail/a1b2c3/resolv.conf.orig
   nameserver fda1:b2c3:0f3e:91c4:7a2d:5b18:c6e0:4d97
   search host.server
   ```

   `search <base_domain>` makes short names work (`ping nas`). The first line is the ownership marker and carries the network id.

**Refusing to take over** (the file is left as is, an error in the log and `status`, the resolver keeps running):
- `/etc/resolv.conf` is a symlink (it belongs to resolved, resolvconf or another manager; use `"resolved"` or `"off"`);
- `dns.listen` is not on port 53 (glibc does not support a port);
- the upstream list is empty (all external names would stop resolving);
- the file carries the marker of another network id (another instance owns it).

**Keeping it.** Every 30 s the node checks the file. If the marker is gone (a DHCP client or NetworkManager rewrote it), the new content is saved as the original, the node's file is written again and a warning is logged.

**Restoring** on stop, on transition to `pending` and when DNS is disabled: the original is written back and `resolv.conf.orig` is deleted. If the file no longer carries this node's marker, it is left alone and the saved original is kept, with a warning.

**After a crash** the file still points at a resolver that no longer answers:
- systemd: `ExecStopPost=/usr/bin/yggtail dns restore --id %i` restores it even after a crash; OpenRC and BusyBox scripts call the same command in `stop`;
- `yggtail dns restore [--id]` restores the original by hand; it does nothing if the file does not carry this network's marker;
- on start, a file that carries this network's marker is not saved as the original: the existing `resolv.conf.orig` is kept.

#### `"off"`

yggtail does not touch resolved or `/etc/resolv.conf`. `status` shows the resolver address. Documented setups:
- `/etc/resolv.conf` written by hand, optionally with a fallback server so that external names survive a stopped node:

  ```
  nameserver fda1:b2c3:0f3e:91c4:7a2d:5b18:c6e0:4d97
  nameserver 192.168.1.1
  options timeout:1 attempts:1
  ```
- dnsmasq or unbound in front: a split DNS recipe (`server=/<domain>/<resolver address>`) for the same domains that `"resolved"` registers.

Names from `base_domain` and PTR inside the network prefix are always answered locally and never leak upstream.

### 7.9. Multiple instances on one machine

Resources of each instance:
- `/etc/yggtail/<id>/`, `/var/lib/yggtail/<id>/`;
- `/run/yggtail/<id>.sock`;
- tun (default `yggtail-<id>`);
- port `0x5a00 + <last byte of id>`;
- table `inet yggtail_<id>`;
- UPnP description `yggtail-<id>`;
- the DNS resolver on its own node address (so several instances can all use port 53);
- the service: `yggtail@<id>` (systemd), `yggtail.<id>` (OpenRC), pidfile `/run/yggtail/<id>.pid`.

Shared between instances:
- multicast port 9001 (`SO_REUSEADDR`); foreign beacons are discarded during decryption;
- `/etc/resolv.conf`: only one instance can own it (`"resolv.conf"` mode refuses when the file carries another network's marker, section 7.8); with `"resolved"` every instance registers its own domains on its own tun;
- the overlay filters: each instance treats the prefixes of all instances on the machine as forbidden underlay addresses (section 7.3).

## 8. Local config

File `/etc/yggtail/<id>/config.hjson`. A missing file is equivalent to `{}`, a missing parameter takes its default value. Unknown keys are a startup error.

**The commented template is part of the product.**
- The text below is stored in the repository as `src/yt/config/default.hjson` and embedded into the binary via `go:embed`. It is the single source of the template: `join`, `yggtail config default` and the documentation take their text from it.
- `yggtail join` (all variants) creates `/etc/yggtail/<id>/config.hjson` from the template if the file does not exist yet. An existing file is not overwritten.
- `yggtail config default` prints the template, `yggtail config check [--id]` checks the instance config and prints the effective values (section 9.1).
- The deb package installs the template as `/usr/share/doc/yggtail/config.example.hjson`.
- **Sync test** (task 0.3): the template parses without errors, and the result matches the defaults in the Go code (`config.Default()`). A new parameter without a line in the template or with a different value fails the test. This keeps the comments from diverging from the code.
- Comments in HJSON are written on a separate line above the parameter, not at the end of the line: for unquoted strings, a trailing comment would become part of the value.

Template (values are the defaults):

```hjson
{
  # ─── Incoming connections ─────────────────────────────────────────────
  # Addresses and ports on which the node accepts connections from other nodes.
  # Each element is a full URI (quic | tls) or a shorthand:
  #   "<address>"         → quic and tls on this address, default port
  #   "<address>:<port>"  → quic and tls on this address and port
  # The default port is 0x5a00 + last byte of the network id (23235 for "a1b2c3").
  # Empty = ["::"] = all IPv4 and IPv6 addresses, default port.
  # Behind a reverse proxy (nginx, HAProxy): the proxy passes TLS through by SNI
  # to the tls listener; announce it via advertise as tls://<name>:443.
  # Examples:
  #   ["192.168.1.10"]                    LAN only
  #   ["[::]:443"]                        quic and tls on 443
  #   ["quic://[::]:23235"]               QUIC only, no tls
  listen: []

  # ─── Advertised addresses ─────────────────────────────────────────────
  # Additional addresses the node announces to other nodes. The node finds its
  # own external addresses by itself (via neighbors and UPnP); this field is
  # needed when automatic discovery fails: port forwarding, DDNS, a reverse proxy.
  # Each element is a full URI (quic | tls) or a shorthand "<host>" / "<host>:<port>"
  # (expands to quic and tls; without a port, the listener's port is used).
  # Examples:
  #   ["vpn.example.com"]                 DDNS name, ports same as the listeners
  #   ["tls://203.0.113.5:443"]           router forwards 443 → 23235
  #   ["tls://vpn.example.com:443"]       node behind nginx/HAProxy (SNI passthrough)
  advertise: []

  # ─── NAT traversal ────────────────────────────────────────────────────
  nat: {
    # Open a port on the router automatically via UPnP / NAT-PMP.
    # false if UPnP is disabled on the router or the port is forwarded manually.
    upnp: true
    # Punch through NAT for direct connections between nodes behind routers.
    # false: all traffic between such nodes goes through nodes with a public IP.
    hole_punching: true
  }

  # ─── Neighbor discovery in LAN ────────────────────────────────────────
  multicast: {
    # Blind beacons: neither the key nor the port is visible in them.
    enabled: true
    # Interfaces on which beacons are neither sent nor listened for (glob).
    exclude: ["yggtail-*", "docker*", "veth*", "br-*", "virbr*", "lo"]
    # If not empty, only these interfaces are used (glob).
    # Example: ["eth0", "wlan*"]
    include: []
  }

  # ─── Links ────────────────────────────────────────────────────────────
  links: {
    # How many persistent links to keep (nodes with a public address and LAN neighbors).
    # More is more resilient to node loss, but adds background traffic.
    persistent: 3
    # How long to keep an idle direct link to a node before closing it.
    # Examples: "1m", "30m"
    direct_idle_timeout: "5m"
  }

  # ─── Network interface ────────────────────────────────────────────────
  tun: {
    # Interface name. Empty = yggtail-<id>, e.g. yggtail-a1b2c3.
    name: ""
    # MTU. 65535 is the upstream value for Linux; minimum 1280.
    mtu: 65535
  }

  # ─── DNS ──────────────────────────────────────────────────────────────
  dns: {
    # Answer queries for network names: <name>.<base_domain>, *.<name>.<base_domain>,
    # domains from the manifest and reverse lookups of network addresses.
    # Other names are forwarded upstream (see nameservers).
    enabled: true
    # Where the resolver listens: "auto" = [<node address>]:53.
    # "auto:5353" uses another port if 53 is taken (dnsmasq, Pi-hole, unbound).
    # /etc/resolv.conf cannot use a port other than 53.
    listen: "auto"
    # How the machine's DNS reaches the resolver:
    #   "resolved"    — register the network's domains in systemd-resolved;
    #                   only network names go to the node (split DNS)
    #   "resolv.conf" — overwrite /etc/resolv.conf with the node's resolver only;
    #                   ALL of the machine's DNS goes through the node, no fallback.
    #                   The original file is restored when the node stops.
    #                   Requires port 53 and an upstream (nameservers below or
    #                   network.nameservers in the manifest)
    #   "off"         — touch nothing; point dnsmasq, unbound or /etc/resolv.conf
    #                   to the resolver address shown by `yggtail status` yourself
    system: "resolved"
    # Upstream servers for names outside the manifest, tried in order.
    # Empty = network.nameservers from the manifest (DNS for the whole network).
    # If not empty, replaces that list on this machine.
    # Each element is an IP, "IP:port" or "[IPv6]:port".
    # Examples:
    #   ["192.168.1.1"]              home router
    #   ["10.0.0.53", "10.0.1.53"]   office DNS
    nameservers: []
  }

  # ─── Firewall (ACL from the manifest) ─────────────────────────────────
  # "nftables" — ACL rules are applied via nftables.
  # "none"     — no filtering: any network member can reach the node on any port.
  firewall: "nftables"

  # ─── Management ───────────────────────────────────────────────────────
  # Admin API socket for yggtail commands. Empty = unix:///run/yggtail/<id>.sock
  # Access: root and the yggtail group.
  admin: ""

  # Log verbosity: "error" | "warn" | "info" | "debug"
  log_level: "info"
}
```

What is not in the config (unlike Yggdrasil): `Peers`, `InterfacePeers`, `AllowedPublicKeys`, `GroupPassword`, multicast passwords, `PrivateKey`, `NodeInfo`, `NodeInfoPrivacy`. Proxies are not supported (section 7.5). The network id and root keys are stored in `trust.json`. ACL, names and `network.nameservers` are set in the manifest.

## 9. CLI

A single binary `yggtail`. Exit codes: 0 — success, 1 — negative check result, 2 — usage error, 3 — runtime error. `--json` on every command that produces output switches the output to JSON.

### 9.1. Node

| Command | Action |
| --- | --- |
| `yggtail run --id <id> [--bootstrap URI]…` | daemon (section 4.3). `--bootstrap` adds hints to `peers.cache.bootstrap` (section 5.5); they persist like hints from `connect` |
| `yggtail join <file\|-> [--key F] [--passphrase-file F]` | join by an invite file, or from stdin (section 9.3) |
| `yggtail keygen [--out F]` | generate a node key, print the pubkey and fingerprint |
| `yggtail config default` | print the commented config template (section 8) |
| `yggtail config check [--id] [--file F]` | check the instance config (or a file) and print the effective values with defaults filled in |
| `yggtail status [--id <id>]` | state, serial, root key fingerprints, own address and name, own endpoints as bootstrap URIs (section 6.5.1), links, NAT, ACL, DNS |
| `yggtail peers [--id]` | links: key, name, URI, transport, latency, bytes |
| `yggtail nodes [--id]` | manifest nodes: name, address, tags, whether a record exists, whether online |
| `yggtail connect <URI> [--id]` / `yggtail connect --forget <URI>` | add or remove a bootstrap hint of a running node (admin API `connect`) |
| `yggtail acl show [--id]` | print the generated nft table |
| `yggtail acl check <from> <to> <port> [--id]` | section 7.7 |
| `yggtail dns restore [--id]` | restore `/etc/resolv.conf` from `resolv.conf.orig` if it carries this network's marker (section 7.8); used by init scripts after the daemon stops (stage 6, task 6.13) |
| `yggtail trust reset (--root <hex>… \| --manifest network.signed) [--id]` | with the node stopped: replace `root_keys` in `trust.json` with full keys (a fingerprint is not enough) or with the keys and manifest from the file; without `--manifest`, delete `manifest.signed` |

`--id` can be omitted if there is exactly one instance on the machine (one directory in `/var/lib/yggtail/`).

**Leaving a network / removing an instance** has no command: yggtail does not manage services (section 9.3). The README documents the manual procedure: stop and disable the service (`systemctl disable --now yggtail@<id>`, `rc-update del yggtail.<id>` and the `/etc/init.d/yggtail.<id>` link), then delete `/var/lib/yggtail/<id>/` and `/etc/yggtail/<id>/`. The admin removes the node from the manifest separately (`net remove-node`); until then the stopped node is just offline.

### 9.2. Network administration

All `net` commands run on the admin machine: it does not need to be a network node, and the root key never leaves it. All except `publish` work offline; `publish` needs network access to at least one member. Admin working directory (`--dir`, current directory by default):
- `network.hjson` — manifest source;
- `network.signed` — signed manifest;
- `root.key` — root key (`--root-key` lets you specify another path);
- `keys/<name>.key` — node private keys generated by `net add-node --generate-key` (PEM, `0600`, directory `0700`), kept until the node is removed so `net invite` can include them; the admin may delete one after the node has joined. Whoever reads this directory also holds `root.key`, so it adds no new exposure;
- `<name>.invite` — invite files written by `net invite`;
- `admin.hjson` — admin settings, not part of the manifest: default bootstrap addresses for invites. `net init` creates it, if it does not exist, from an embedded commented template (`src/yt/config/admin.hjson`, `go:embed`) with an empty list:

  ```hjson
  {
    # Reachable members: bootstrap addresses for invites (net invite)
    # and destinations for net publish.
    # Take them from `yggtail status` or the "endpoints changed" log lines of a
    # reachable node; keep ?key= so new nodes accept only that node.
    # Example:
    #   ["quic://203.0.113.5:23235?key=<hex>", "tls://vpn.example.com:443?key=<hex>"]
    bootstrap: []
  }
  ```

  A missing file is the same as an empty list. Unknown keys are an error.

Typical network change cycle:

```
# on the admin machine
yggtail net add-node --name phone --tags guest --generate-key    # edit + sign; key → keys/phone.key
yggtail net invite --name phone                                 # → phone.invite
# phone: yggtail join phone.invite — it pushes the manifest itself (section 6.7)

# removals and edits (ACL, tags, domains, DNS) are published from the admin machine:
yggtail net remove-node --name tablet
yggtail net publish                                             # pushes network.signed to members from admin.hjson
```

**`net add-node --address A`** (task 6.19). `A` uses the shorthand syntax of `advertise` (section 8): `"<host>"` → `quic://<host>:<default port>` and `tls://<host>:<default port>`; `"<host>:<port>"` → quic and tls on that port; a full `quic://` or `tls://` URI → exactly that. `<host>` is an IP or a DNS name and passes the host filter of section 5.4. Each resulting URI gets `?key=<node key>` and is appended to `bootstrap` in `admin.hjson` (created from the template if missing); entries already present are not duplicated. A node's own invite never gets URIs pinned to its own key; the invites of all other nodes do, so nodes added together (several `add-node` calls, then `net invite` for each) find each other. If `network.signed` cannot be written, `admin.hjson` is not changed.

Commands change `network.hjson` and `admin.hjson` via `hjson.Node`, comments are preserved.

**Signing and checks per command.** `net add-node` and `net remove-node` validate (section 5.3) and sign exactly like `net sign`; validation runs before signing, so no separate verification of the result is needed. `net root add/remove` deliberately do not sign: the admin picks the signing key (`net sign --root-key …`, root rotation). `net invite` and `net publish` (including `--local`) use the existing `network.signed` and first check it (task 6.22):
1. **Verify** like `net verify`: the envelope is signed by a key from its own `root_keys`, the schema is valid, and its `network.id` equals the id in `network.hjson`. A failure is an error.
2. **No unsigned edits:** `network.hjson` parsed into the manifest structure must equal the payload of `network.signed` (`net sign` writes `serial` back, so a signed source matches exactly). A difference is an error: "network.hjson has changes that are not signed; run `yggtail net sign`". `--force` skips this check (not the first one) to invite or publish the last signed manifest on purpose.

`net publish` with an explicit `file` other than `./network.signed` skips check 2 (the file is not tied to this `network.hjson`). Everything without a dedicated command (tags and `domains` of existing nodes, ACL, `base_domain`, `network.nameservers`) is edited by hand in `network.hjson`, followed by `net sign`.

**Replacing a node key** (compromised or lost `node.key`, reinstalled machine) has no command (owner's decision, 2026-12-05); the README documents it:
1. On the node: `yggtail keygen --out new.key`; send the pubkey to the admin.
2. At the admin: replace `key` of that node in `network.hjson` (name, tags and `domains` stay), `net sign`, publish on any node.
3. On the node: stop the service, replace `/var/lib/yggtail/<id>/node.key` with `new.key` (`0600`), start it. `trust.json` stays; the node starts in `pending` and becomes `active` when the manifest with its new key arrives (a stored manifest restricts it to member keys, section 7.2, which is enough to fetch it).

The node address and subnet change with the key (section 7.3): names and ACL keep working, hard-coded addresses and the LAN behind a subnet router must be updated.

| Command | Action |
| --- | --- |
| `yggtail net init [--id HHHHHH] --base-domain D` | create `root.key` and `admin.hjson` (each only if it does not exist) and `network.hjson` with this key in `root_keys`, empty `nodes` and the ACL rule that allows all traffic between nodes (section 7.7). Without `--id`, a random 24-bit id is chosen |
| `yggtail net sign [--root-key F]…` | validation (section 5.3), `serial = max(prev + 1, now)` (prev is taken from `network.signed` if it exists), write `serial` to `network.hjson`, sign with all specified keys (`root.key` by default), write `network.signed` |
| `yggtail net verify [file]` | check the envelope and schema, print the serial and fingerprints of the signing keys |
| `yggtail net publish [file] [--to URI]… [--force]` | check `network.signed` (see "Signing and checks per command" above), then push the envelope (`./network.signed` by default) from the admin machine to members: every URI with `?key=` from `admin.hjson` `bootstrap`, or the given `--to` URIs (section 6.7, "Admin push"). Prints the verdict of each destination; exit code 0 if at least one accepted it or already had it, 3 otherwise |
| `yggtail net publish --local [file] [--id] [--wait] [--force]` | **on a network node:** check the envelope like above, then hand it to the running node via admin API `publishManifest`; for a machine that is itself a node or cannot reach members from outside. With `--wait`, wait for propagation (section 9.4) |
| `yggtail net add-node --name N [--tags a,b] (--key HEX \| --generate-key) [--address A]…` | add a node and sign (`net sign`); no invite is written. `--generate-key` stores the node key in `keys/<name>.key`. `--address` records where the node can be dialed: each value is added to `bootstrap` in `admin.hjson` as a URI pinned to the node's key (see below) |
| `yggtail net remove-node --name N` | remove a node and sign; also remove the `bootstrap` entries of `admin.hjson` pinned to its key and `keys/<name>.key` |
| `yggtail net invite --name N [--bootstrap URI]… [--passphrase-file F] [--out F] [--force]` | check `network.signed` (see "Signing and checks per command" above), then write the invite file `<name>.invite` for a node in `network.signed` (section 9.4); with the node key if `keys/<name>.key` exists. The same command re-issues a lost invite or one for restoring a node from its `node.key` backup; the manifest is not changed |
| `yggtail net root add <hex>` / `yggtail net root remove <hex\|FP>` | change `root_keys` in the source (without signing) |

### 9.3. `join`

`yggtail join <file|-> [--key F] [--passphrase-file F]` is the only way to join, including the first node of a network (section 15, item 68):
1. Read the invite file (or stdin for `-`; at most 128 KiB). Ask for the passphrase on the TTY (`/dev/tty`, so stdin can carry the file) or read it from `--passphrase-file`. Decrypt.
2. Verify the manifest: the envelope is signed by one of the invite's `root_keys`, the schema is valid, `network.id` equals the invite `id`. The invite was received from the admin and is trusted like a local file (no TOFU over the network).
3. If `/var/lib/yggtail/<id>/` already exists, error.
4. The node key: from the invite `key` (then `--key` is a usage error), otherwise from `--key F` (then it is required). The public key must equal the key of `name` in the manifest; otherwise an error naming the node and the expected fingerprint.
5. Create directories, `trust.json` (id and the manifest's `root_keys`), `node.key`, `manifest.signed`, `peers.cache` with the bootstrap URIs; the config from the template if it does not exist (section 8).
6. Print how to start the node (see "Starting the service" below). When started, the node is `active`. It links with other members once they have a manifest containing its key; with a pinned bootstrap address in the invite it delivers that manifest itself (section 6.7), otherwise the admin runs `net publish` (section 9.4).

**Starting the service.** yggtail never manages services (owner's decision, 2026-12-05, task 6.16): `join` does not enable, start, stop or link anything, and no command does. `join` only prints the commands for the init system it detects, for the admin to run:
- **systemd** (`/run/systemd/system` exists): `systemctl enable --now yggtail@<id>`.
- **OpenRC** (`/run/openrc` exists): `ln -s /etc/init.d/yggtail /etc/init.d/yggtail.<id>`, `rc-update add yggtail.<id> default`, `rc-service yggtail.<id> start`.
- **Otherwise** (BusyBox init and others): `/etc/init.d/S42yggtail start` (if the script is installed) or `yggtail run --id <id>`.

The same commands, and their reverse for leaving a network (section 9.1), are in the README.

If systemd-resolved is not found, `join` sets `dns.system: "off"` in the config it creates from the template and prints a hint about `"resolv.conf"` mode and manual setup. An existing config is not changed.

There is no join without an invite (by a single bootstrap address, TOFU, or from a bare manifest file). A node whose key must never leave it runs `yggtail keygen`, sends the public key to the admin, receives an invite (`net add-node --key`, then `net invite`) and joins with `--key`.

### 9.4. Invites and publishing

**An invite file** is written only by `net invite --name N` (section 15, item 72), offline, as `<name>.invite` in the working directory (`--out F` for another path), mode `0600`. `net add-node` only edits and signs, so several nodes can be added first and invited afterwards; then each invite already lists the addresses of the others.
- `id`, `root_keys` and `manifest` — from the existing `network.signed`, which must contain the node (an error otherwise, with a hint to run `net sign`);
- `bootstrap` — from `--bootstrap`, otherwise from `admin.hjson`, minus the URIs pinned to this node's own key. If nothing remains, a warning: the node will find others only via multicast in the LAN (expected for the first node of a network);
- `key` — from `keys/<name>.key` if it exists; it must match the node's key in the manifest;
- the passphrase comes from `--passphrase-file` or is entered on the TTY twice; shorter than 8 characters is an error. A reminder to send the passphrase over a separate channel from the file is printed to stderr; if the invite has no bootstrap URI with `?key=`, also a reminder to run `net publish`, because the node cannot deliver its manifest itself.

No `net publish` is needed to add a node: after `join`, the node pushes the manifest from its invite to a pinned bootstrap node before linking (section 6.7), and gossip spreads it from there. This needs at least one bootstrap URI with `?key=` (`net add-node --address` writes them). For removals and edits that no joining node carries, the admin runs `net publish` on the admin machine; it pushes the manifest to the members listed in `admin.hjson`.

**`net publish` (admin push)** reports one line per destination: `accepted`, `already newer or equal`, `rejected: signature, network id, schema or size` (the server returns only the verdict byte, section 15 item 94) or the connection error. One acceptance is enough: gossip delivers the manifest to the rest within seconds (section 6.2).

**`net publish --local --wait`** (on a node), after `publishManifest`, polls admin API `getManifestPropagation` every 2 s. This is the list of neighbors with their latest serial from `ManifestHave`. The command waits until at least one neighbor with a public endpoint has serial ≥ the new one, but no longer than 60 s; on timeout it prints a warning.

## 10. Admin API

Upstream protocol: JSON `{"request":"<name>","arguments":{…}}` over a unix socket (`src/admin`). Handlers are registered via `AdminSocket.AddHandler`.

**Access permissions.** Directory `/run/yggtail` — `0750`, socket — `0660`, owner `root`, group `yggtail` (created by the package). Only root and members of the `yggtail` group have access to the API: through the API one can publish manifests and inject addresses to connect to (`connect`). A TCP address for the admin API is not supported.

| Request | Arguments | Response |
| --- | --- | --- |
| `getStatus` | — | `{state, missed_rotation{serial,signer_fps[],from,time}|null, id, serial, root_fps[], self{key,fp,name,address,subnet}, endpoints[{uri,source,scope}], nat, acl, dns, links_count}` |
| `getNodes` | — | manifest nodes with flags `has_record`, `online` |
| `getLinks` | — | links with `PeerInfo` fields + `remote_addr` + node name |
| `getManifest` | — | envelope of the current manifest |
| `publishManifest` | `{envelope}` | `{accepted:bool, reason}` |
| `getManifestPropagation` | — | `[{key, name, serial, public:bool}]` |
| `getEndpoints` | — | known endpoint records (payload) |
| `connect` | `{uri, forget:bool}` | `{ok, error}` |
| `aclShow` | — | nft table text |

Upstream handlers (`getPeers`, `getSessions`, etc.) remain.

## 11. Changes to the yggdrasil-go core

Complete list. All changes are marked `// yggtail:`, each has a unit test.

1. **`KeyFilter`** (`src/core/options.go`, `src/core/link.go`).
   - New option `KeyFilter func(key ed25519.PublicKey, inbound bool) bool`, stored in an `atomic.Pointer`. There is a method `Core.SetKeyFilter(f)` that can be called on the fly.
   - The check is in `links.handler` after the handshake, **for all link types, including local** (next to the `AllowedPublicKeys` check, [link.go:669](src/core/link.go#L669)). Rejection closes the connection with the error "key not allowed".
   - Stage 6: option `MaxInboundPerKey` (yggtail: 4); an inbound link beyond the limit is closed after the handshake.
2. **QUIC on a shared UDP socket** (`src/core/link_quic.go`, `src/core/options.go`, `src/core/core.go`).
   - Option `SharedQUIC` (yggtail: on); without it, upstream behavior is unchanged.
   - `linkQUIC` holds a `quic.Transport` per listen address; listeners can appear and disappear independently, and a stopped listener releases its transport and UDP socket.
   - `listen` uses `Transport.Listen`.
   - `dial` uses `Transport.Dial` of the transport of the matching family (without a transport — as now, `quic.DialAddr`).
   - New methods `Core.QUICTransports()` — for natt access to `WriteTo` and `ReadNonQUICPacket`.
   - Option `QUICLiveness{KeepAlive, IdleTimeout}` (upstream default 20 s / 1 min; yggtail: 1 s / 4 s) so that dead standby links between relays are detected without application traffic (section 12, "Relay failover timing").
   - **Link ownership** (`src/core/link.go`). With shared sockets an inbound and an outbound connection can have the same remote URI. Inbound links are tracked by receiving listener and remote URI, outbound links by the configured dial; removing a dial or rejecting a duplicate never closes another live link.
   - The default logger is initialized before listeners and dials start (data race fix).
3. **Ext messages** (`src/core/types.go`, `src/core/proto.go`, `src/core/api.go`).
   - `typeProtoExt = 0x80`.
   - `Core.SetExtHandler(func(from ed25519.PublicKey, subtype byte, body []byte))` and `Core.SendExt(to ed25519.PublicKey, subtype byte, body []byte) error`.
   - The handler is called outside the core actor (in a separate goroutine or via a channel) so as not to block routing.
   - Stage 6: `receiveExt` calls the option `ExtFilter func(key, subtype) bool` (falling back to `KeyFilter`) before the rate-limit map, because the `pending` and grace exceptions of section 7.2 depend on the subtype; handlers run in a fixed worker pool with a bounded queue instead of one goroutine per message (section 6.1).
4. **ipv6rwc** (`src/ipv6rwc/ipv6rwc.go`).
   - `SetKeyResolver(func(addr address.Address) (ed25519.PublicKey, bool))` and `SetSubnetResolver(func(s address.Subnet) (ed25519.PublicKey, bool))`. If the resolver returned a key, the packet is sent directly to that key without `sendKeyLookup`. If the address is within the network prefix but the resolver did not find a key, the packet is dropped.
   - `SetSourceFilter(func(key ed25519.PublicKey) bool)`: incoming packets from keys that do not pass the filter are dropped (`readPC`, next to [ipv6rwc.go:274](src/ipv6rwc/ipv6rwc.go#L274)).
5. **Closing links by key** (`src/core/api.go`, `src/core/link.go`): `Core.CloseLinksTo(key ed25519.PublicKey)` closes all links with this key (of any type).
6. **Peer address** (`src/core/api.go`): `PeerInfo.RemoteAddr string` — `conn.RemoteAddr().String()` of the link; `PeerInfo.LocalAddr string` — the local socket of the link; `PeerInfo.LinkID string` — the QUIC exporter ID used by observed-address reports (section 6.5), empty for `tls`.
7. **Address scheme** (`src/address/`; stage 6 replaces the stage 1 `SetPrefix` with scheme v2, section 7.3).
   - `SetNetwork(id [3]byte)` with a panic on a repeated call. It switches `AddrForKey`, `SubnetForKey`, `Address.IsValid`, `Subnet.IsValid` and `GetPrefix` to scheme v2; `GetPrefix` returns the 4-byte `fd<id>` and the prefix length is 32.
   - `Address.GetKey` / `Subnet.GetKey` (partial key lookup) are not supported in scheme v2: yggtail resolves addresses through the manifest (item 4), and a packet without a resolver match is dropped.
   - Pure functions `NetworkPrefix(id)`, `NodeAddr(id, key)`, `NodeSubnet(id, key)` for `src/yt/*`.
   - tun takes the prefix length from `address` instead of `8*len(prefix)-1` (`address.PrefixLength()`; the yggtail tun setup in `src/yt/node` uses it too).
   - With scheme v2 the ironwood bloom transform in `core` is the identity: v2 addresses carry no key bits, so path lookups use full keys (`address.NetworkSet()`).
   - `resetNetworkForTest()` in `export_test.go`. Without `SetNetwork`, upstream behavior and tests are unchanged.
8. **Multicast** (`src/multicast/`).
   - An option that replaces beacon construction and verification with external functions: `BeaconCodec{Encode(port uint16) [][]byte; Decode(pkt []byte) (port uint16, ok bool)}`.
   - A group option (`GroupAddress`).
   - Option `InterfaceFilter func(name string) bool`, evaluated on every interface rescan (include/exclude globs, section 6.4).
   - The machine's own source addresses are collected on all interfaces, including excluded ones, to drop own beacons; per-interface listeners are released when discovery stops.
   - Without the options, upstream behavior is unchanged.
   - With a codec set, `CallPeer` is called without `key` and `password` in the URI.
   - Stage 6: `Decode` also returns the sender key and a dial decision; `CallPeer` gets `?key=<hex>` (section 6.4, beacon v2).
9. **`PeerFilter`** — an upstream mechanism; only its value in `cmd/yggtail` changes (section 7.2). Stage 6: link-local and `169.254.0.0/16` are also forbidden after name resolution; core applies the filter to resolved addresses in `findSuitableIP`, which now receives the dial interface so that interface-bound link-local dials (multicast beacons) still pass (`src/core/yggtail_peerfilter.go`, task 6.9).
10. **Authenticated link handshake** (stage 6, `src/core/version.go`, `src/core/link.go`, `src/core/link_*.go`). Option `AuthenticatedHandshake`; without it, upstream behavior is unchanged.
   - Metadata gains a field `metaNonce` (32 random bytes, wire id `0x7974`, away from upstream ids). With the option, a peer without it is rejected, and the node announces minor version `ProtocolVersionMinor | 0x8000`, so builds without item 10 fail the version check before any proof is exchanged.
   - After both metadata blocks are exchanged, each side sends `proof = Sign(priv, "yggtail-link-v1" || 0x00 || role || binding || nonce_dialer || nonce_listener || key_dialer || key_listener)`, `role` = 0 for the dialer and 1 for the listener, and verifies the peer's proof with the peer's key and opposite role.
   - `binding` (32 bytes): `ExportKeyingMaterial("EXPORTER-yggtail-link-v1", nil, 32)` for `tls` and `quic`; 32 zero bytes for upstream transports without TLS (`unix`, `ws`, `tcp`), which yggtail does not use.
   - Pinned keys (`?key=`) and `KeyFilter` are checked against the authenticated key. The handshake stays within the 10 s timeout.
11. **Admin socket** (`src/admin/admin.go`, `src/admin/addpeer.go`).
   - `NewOnListener(core, log, listener, validatePeer, register)` serves a caller-owned listener (the permission-checked unix socket of section 10) and registers all handlers before the first request is accepted.
   - `validatePeer` is applied to the URI of the upstream `addPeer` handler, so it obeys the same scheme and host rules as `connect` (section 7.5). The `interface` argument is not checked yet (stage 6 finding I4); from stage 7 (task 7.2) a non-empty `interface` is rejected.
12. **Manifest push protocol on link listeners** (option `ManifestPush`; `src/core/yggtail_push.go` with call sites in `link.go`, `link_tls.go`, `link_quic.go`, `tls.go`, `options.go`, `core.go`; stage 6, task 6.20).
   - The `tls` and `quic` listeners also offer the ALPN protocol `yggtail-manifest-v1`. A connection that negotiates it never enters the link handshake or ironwood; it is handed to `Core.SetManifestPushHandler(func(c net.Conn, remote net.Addr))` (for QUIC, the first bidirectional stream). Without a handler, such connections are closed; without the option, upstream behavior is unchanged.
   - `Core.PushManifest(ctx, u *url.URL, key ed25519.PublicKey, envelope []byte) (byte, error)` dials the URI with this ALPN (through the shared QUIC transport for `quic`), checks the server certificate key and performs the exchange of section 6.7.

## 12. Stages and tasks

Each task lists its files, essence and check. A stage is closed when its acceptance criteria are met.

**Subsystems of future stages.** Until a subsystem is implemented, the corresponding config fields are accepted but have no effect, and a "not implemented" warning is printed at startup. Specifically:
- before task 2.2, only `firewall: "none"` is supported; the value `"nftables"` (the default) is a startup error with a hint. Stage 1 test bench configs explicitly set `firewall: "none"`;
- before tasks 2.4–2.6, DNS is not started;
- before task 3.5, multicast is disabled (upstream beacons with a plaintext key are never used);
- before task 3.1, endpoint records are not issued; nodes connect only via bootstrap hints.

### Stage 0. Foundation

| # | Task | Check |
| --- | --- | --- |
| 0.1 | ✅ Done: remotes `origin` (fork) and `upstream`, full history, local branch `yggtail` from `develop` (`c26760b`). Remaining: push `yggtail` to the fork — on the owner's command | `git log` contains the upstream history |
| 0.2 | CI (GitHub Actions, based on upstream `ci.yml`): `go build ./...`, `go vet`, `go test ./...`, `golangci-lint` (upstream config), build of `cmd/yggdrasil` and `cmd/yggtail` | green CI on push to the fork |
| 0.2a | Packaging based on upstream `pkg.yml` and `docker.yml`: keep the Linux jobs — vendored sources, deb (`contrib/deb/generate.sh`, architectures as in upstream) and the Docker image — and switch them to the `yggtail` binary; disable the macOS, Windows and Router jobs. In the deb: `/usr/bin/yggtail`, `yggtail@.service`, creation of the `yggtail` group in `postinst`, directories `/etc/yggtail`, `/var/lib/yggtail`, template `/usr/share/doc/yggtail/config.example.hjson` | artifacts build in CI, the deb installs on the test bench |
| 0.3 | Skeleton of `cmd/yggtail` (subcommands without logic), `src/yt/config`: HJSON loading, `config.Default()`, error on unknown keys, template `default.hjson` via `go:embed`, `config default`, `config check` | unit: config parsing; template sync test against `config.Default()` |
| 0.4 | Test bench `test/netns/` (section 14): topology scripts, `go test -tags netns` harness | the test bench brings up 4 upstream `yggdrasil` nodes, they ping each other |

**Stage 0 acceptance:** CI is green, scenarios with both NAT types work on the test bench.

**Implementation status (2026-12-03):** Tasks 0.2–0.4 are implemented locally. The build, vet, unit tests and four-node NAT scenarios passed on Go 1.26 and 1.27. All seven Debian packages built, and the amd64 package passed an installation check. The owner accepted local verification for all stages in place of hosted CI. Stage 0 is complete.

### Stage 1. Closed network based on a signed manifest (MVP)

| # | Task | Check |
| --- | --- | --- |
| 1.1 | `src/yt/keys`: generation, PEM, fingerprint | unit: fingerprint format, PEM round-trip |
| 1.2 | `src/yt/manifest`: schema, validation (all rules of 5.3), envelope, signing and verification | unit: each validation rule; signature, corrupted payload and signature, unknown key |
| 1.3 | `src/yt/trust`: acceptance rules of 7.1, `stale-trust` (replaced by the missed rotation record, task 6.7), rejected cache, atomic write | unit: serial rollback, foreign id, signature by an unknown key, rotation A→B, missed rotation, repeated request for a rejected one |
| 1.4 | Core item 7 (prefix; replaced by address scheme v2, task 6.15) | unit `address`; `cmd/yggdrasil` works as before |
| 1.5 | Core item 1 (`KeyFilter`), item 5 (`CloseLinksTo`), item 6 (`RemoteAddr`) | unit in `core`: rejection of a foreign key on inbound, outbound and local |
| 1.6 | Core item 3 (ext messages) + `src/yt/ext` | unit: exchange between two cores in one process |
| 1.7 | `src/yt/node`: lifecycle 4.2–4.3, listeners 7.5 (without the shared UDP socket), `PeerFilter`, simplified bootstrap dialer (while there are no links — `CallPeer` over `peers.cache.bootstrap` with pauses 1 s → 60 s; replaced by linkmgr in task 3.3) | integration: `run` starts and stops cleanly; a node without links connects to bootstrap |
| 1.8 | Core item 4 (ipv6rwc) + hooking up to the manifest | integration: a packet from a key not in the manifest does not reach tun |
| 1.9 | Manifest gossip 6.2, admin API `publishManifest`, `getManifest`, `getStatus` | test bench: publishing on one node → all 4 nodes get the new serial within ≤ 90 s |
| 1.10 | CLI: `keygen`, `net init/sign/verify/publish/add-node --key/remove-node`, `run --bootstrap`, `connect`, `status`, `peers`, `nodes`, `trust reset`, `net root add/remove`, `join --manifest`, invite without a key (`src/yt/invite` without `join-enc`, `net invite --bootstrap`, `join <invite> --key`); invite strings and `join --manifest` are replaced by invite files in task 6.5 | test bench: acceptance scenario below |
| 1.11 | Init scripts modeled on upstream ([contrib](contrib)): `contrib/systemd/yggtail@.service` (`ExecStart=/usr/bin/yggtail run --id %i`, `CAP_NET_ADMIN`, `CAP_NET_BIND_SERVICE`, `modprobe tun` in `ExecStartPre`); `contrib/openrc/yggtail` — multi-instance, the id is taken from the `RC_SVCNAME` suffix (`yggtail.a1b2c3`), `start-stop-daemon` with pidfile `/run/yggtail/<id>.pid`; `contrib/busybox-init/S42yggtail` — starts and stops all instances for which `/var/lib/yggtail/<id>/trust.json` exists. Stopping is via SIGTERM (section 4.3). Init system detection in `join` (section 9.3; since task 6.16 `join` only prints the start commands). ~~The OpenRC and BusyBox scripts are installed from the tarball~~ (superseded, section 15 item 95): the OpenRC script ships in the Alpine package (`contrib/apk/generate.sh`), the BusyBox script is copied from the repository; neither is in the deb | manual check on the test bench: systemd, OpenRC (Alpine container), BusyBox |

**Stage 1 acceptance** (test bench, 4 nodes: `pub1` with a public IP, `a1`, `a2`, `b1` behind NAT; the admin machine is the test bench host outside the namespaces, not a node):
- On each node `yggtail keygen --out node.key`; the pubkeys are passed to the admin.
- At the admin: `net init --base-domain test.lab`, `net add-node --key …` for all 4 keys. `network.signed` is copied to `pub1`.
- On `pub1`: `yggtail join --manifest network.signed --key node.key` and starting the service.
- At the admin: `net invite --bootstrap <URI pub1>`.
- On `a1`, `a2`, `b1`: `yggtail join <invite> --key node.key`.
- Further changes: `net remove-node`/`add-node` at the admin, copying to any node, `net publish` there.
- Test bench configs: `firewall: "none"` (ACL arrives in stage 2).
- All nodes are `active` and ping each other at network addresses (in stage 1, via `pub1`).
- A node with a key not in the manifest does not establish a link with any node.
- After `net remove-node` at the admin and `net publish` on any node, the removed node loses all links and moves to `pending` within ≤ 90 s.
- A manifest with a lower serial is rejected.
- Root rotation following the procedure in 7.1 completes without loss of connectivity.

**Local verification (2026-12-03):** Stage 1 passed with four nodes under both NAT configurations, including eviction, readmission, serial rollback and live root rotation. Two instances passed start, restart and stop checks under systemd, OpenRC and BusyBox.

### Stage 2. DNS and ACL

Tasks 2.4–2.6 and the DNS part of the acceptance below describe the stage 2 implementation (regex names, `all`/`domains` modes, `dns.systemd_resolved`, `network`/`system` keywords). Task 6.13 replaces them; section 7.8 is the current specification.

| # | Task | Check |
| --- | --- | --- |
| 2.0 | Verify systemd-resolved behavior before implementing DNS: (a) `~.` on one interface takes all unmatched queries, interfaces with only `default-route` do not get them; (b) resolved can reach the resolver at the tun address (`dns <tun> <node address>`); (c) `dns.listen: "auto:5353"` (`[addr]:5353`); (d) two interfaces with `~.`. If (a) or (b) is not confirmed, fix section 7.8 before task 2.4 | test bench with systemd in a container; record the result in section 15 (item 13) |
| 2.1 | `src/yt/acl`: grammar, compilation, `acl check` | unit: the 10 examples from 7.7 + edge cases (empty `acl`, missing `acl` field is a validation error, `subnet:`, `subnet:*`) |
| 2.2 | nft script generation, atomic application, "deny-all" table, fail closed at startup | unit: golden files of the scripts; test bench: `nft list table` |
| 2.3 | Conntrack revocation after application (selective) and the "new TCP only with SYN" rule | test bench: an open SSH session is cut after the allowing rule is removed, including when the first packet after removal is a server keepalive; another allowed SSH connection is not cut |
| 2.4 | `src/yt/dns`: name matching (order of 7.8), answers, PTR; regex suffixes (`src/yt/manifest`) and `net sign` warnings | unit: table of cases from 7.8; suffixes for the examples from 7.8 and edge cases (whole literal, no dot, public TLD) |
| 2.5 | Upstream forwarding, expansion of `dns.nameservers` (IP, `network`, `system`), exclusion of own addresses | unit with fake upstreams; test bench: `dig google.com` via the node |
| 2.6 | Integration with resolved (`dns.systemd_resolved`): `all`/`domains`/`off` modes, `join` choosing `off` when resolved is absent, recalculation on a new manifest, `revert`, registration of regex suffixes | test bench with systemd in a container or netns, record the result in section 15 |
| 2.7 | CLI `acl show/check`, admin `aclShow` | — |

**Stage 2 acceptance:**
- `ping nas.host.server` and `ping x.nas.host.server` work from any node.
- `git.example.com` and regex names resolve to the address of the right node in `domains` mode (with a suffix) and `all` mode (any), external names resolve via upstream; in `domains` mode external names bypass the node's resolver.
- A real domain listed as an exact name in `domains` always resolves to the node's address on the test bench (`resolvectl domain` shows it as a routing domain of tun).
- ACL examples 1–10 give the expected allow and deny on the test bench (scripted test).
- Stopping the node returns DNS and nft to their original state.

**Local verification (2026-12-03):** Stage 2 passed four-node DNS and ACL tests, live SSH revocation and the systemd-resolved routing checks in item 13.

### Stage 3. Automatic discovery

| # | Task | Check |
| --- | --- | --- |
| 3.1 | `src/yt/endpoints`: address collection (listeners, interfaces, `advertise`), endpoint record, host filter, `seq` | unit: filter, `advertise` expansion |
| 3.2 | Record gossip 6.3 (immediate forwarding + reconciliation), `peers.cache` | test bench: a new record reaches all nodes within ≤ 10 s; with forwarding blocked (the test disables it), within ≤ 90 s via reconciliation |
| 3.3 | `src/yt/linkmgr`: persistent links, happy eyeballs, retries, bootstrap | unit with a fake core; test bench: after restarting all nodes without `--bootstrap`, the network assembles from the cache |
| 3.4 | On-demand direct links, closing on idle | test bench: two nodes in one LAN behind a shared NAT have a direct link after exchanging traffic |
| 3.5 | Core item 8 (multicast) + `src/yt/beacon` | unit: encryption and decryption, a foreign id or root does not decrypt; test bench: two nodes in one L2 without internet find each other |
| 3.6 | Invites (addition to 1.10): `admin.hjson`, `net add-node --generate-key`, `join-enc` (replaced by invite files, task 6.5), `net publish --wait`, `join <invite>` in "with key" mode | unit: formats; test bench: both modes |
| 3.7 | admin `getEndpoints`, `getManifestPropagation`, `getNodes`, `getLinks` | — |

**Stage 3 acceptance:**
- A new node joins the network with a single command using an invite with a key.
- A node with an invite without a key joins after `net add-node --key`.
- After restarting all nodes, the network assembles without manual hints.
- In an isolated L2 segment, nodes connect via multicast.
- A sniffer (`tcpdump`) in the LAN sees neither keys nor the port in beacons.

**Local verification (2026-12-03):** Stage 3 passed the four-node invite, endpoint propagation, direct-link and cache-only restart scenario, plus the isolated-LAN encrypted beacon capture.

### Stage 4. NAT traversal

| # | Task | Check |
| --- | --- | --- |
| 4.1 | Core item 2 (QUIC on a shared UDP socket) | unit: listen and dial through one port |
| 4.2 | Observed address 6.5, NAT type detection | test bench: correct `nat` for `none`, `cone`, `symmetric` |
| 4.3 | UPnP / NAT-PMP 7.6 | test bench with miniupnpd in a netns router |
| 4.4 | Hole punching 6.6 | test bench: two nodes behind cone NAT get a direct QUIC link; behind two symmetric NATs they stay on relaying without errors |

**Stage 4 acceptance:**
- Between nodes behind cone NAT, traffic goes directly; this is visible in `yggtail peers`: there is a link with that node.
- The UPnP mapping appears and is removed.
- The stage 1–3 regression passes on the test bench.

**Local verification (2026-12-03):** Two cone-NAT peers exchanged probe packets and established a direct QUIC link. Two symmetric-NAT peers continued exchanging data through the relay. The miniupnpd router bench verified UDP and TCP mapping creation, traffic and removal for IGDv2 and NAT-PMP.

#### Stage 4 follow-up: observed addresses

- 4.5 Correlate observations with the actual local QUIC socket. Require two independent observer IPs per socket. Test different stable mappings on two local ports, a destination-dependent mapping on one port, and ambiguous legacy responses.
- 4.6 Send all observed endpoints in bounded, independently usable messages. Merge valid responses for the current nonce, tolerate duplicates and reordering, and replace old observations on refresh. Test more than 128 addresses and the extension message size limit.
- Local acceptance (2026-12-03): tasks 4.5 and 4.6 passed the two-socket classification tests, live QUIC socket identification, reordered and duplicated 280-row response, and both four-node NAT scenarios.

#### Local release qualification

1. Keep SSH and bulk TCP sessions open during direct-path and relay outages. Measure traffic gaps to one-second resolution and record any reconnects.
2. Run DNS and ACLs with both leaves behind symmetric NATs. Withdraw one relay, verify DNS and allowed traffic, revoke an active session and verify denial after the relay returns.
3. Install two packaged nodes, upgrade one and check mixed-version traffic. Downgrade and restore from a backup. Verify node identity, address, trust and service startup without a new invite.

Local verification (2026-12-04):

- `TestFailoverSessions` verifies the active data path using transport byte counters and keeps the same SSH channel and bulk TCP socket across both outages. It records per-event delivery gaps and validates payload sequence and hashes.
- `TestPolicyWithSymmetricNATAndRelayLoss` verifies local DNS on both leaves, an established control session and new connections while applying a signed policy through the remaining relay. It also checks revocation after switching traffic back to the restored relay.
- `test/upgrade/run.sh old.deb new.deb` passed with Debian amd64 packages from `08c1413` and `ff35cdd`, including mixed-version root rotation, downgrade and clean-machine restore. Restart each running systemd instance after package replacement.

#### Relay failover timing

- Instrument the fault injection, peer removal on the leaves and standby, alternate underlay traffic, bidirectional overlay delivery and the sequence numbers and transmission times of inner TCP data. The passive mode of `TestFailoverSessions` observes the original SSH and TCP connections. Set `YGGTAIL_FAILOVER_PASSIVE=0` to add timestamped one-way UDP probes at 10 Hz in both directions.
- Compare QUIC neighbor detection under an actual relay blackhole and under ordinary packet loss. `TestImpairedRoute` holds a busy path under 1% random loss and 80 ± 20 ms of egress delay. Record drops, application progress, link continuity and the observed traffic path.
- The yggtail daemon sets a one-second QUIC keepalive interval and a four-second idle timeout (section 11, item 2). This covers standby links between relays where no application payload triggers the mesh peer monitor. The underlying QUIC implementation enforces a minimum idle deadline of three probe timeouts.
- With shared UDP sockets, inbound and outbound connections can have the same remote URI. Track inbound connections by receiving listener and remote URI. Removing a configured dial or rejecting a duplicate must leave other live connections registered.
- Local verification (2026-12-04): with the same four identities, the same failed relay carrying both directions and the link ownership fix in both builds, the standby dropped the unreachable peer at 6.509 s with the original idle settings and 4.138 s with the new settings. Fresh A→B datagrams arrived at 8.066 s and 5.993 s. SSH replied at 13.688 s and 6.774 s; the control TCP retransmission at 6.839 s preceded path recovery. These are observations for that topology, not a failover guarantee.
- The release binary stayed on its direct path during an 80 s impaired run (127 netem drops, 465 verified 64 KiB frames, 91 SSH replies). With impairment still active, a separate run cut the direct link and the active relay in succession; the same two sessions delivered 10,878,976 verified bytes and 36 SSH replies without reconnecting. The longest SSH gap on relay removal in that run was 6.848 s.
- Separate dependency finding: the race detector reports a concurrent read in the Ironwood `network.Debug.GetPeers` latency calculation while a peer updates its timing fields. The local link ownership regression exercises the public peer snapshot. A local Ironwood patch was tried (`a15f8ce`) and reverted (`ecee774`) because Ironwood is not forked (section 3.2); the race is to be reported upstream and remains open.
- Operational follow-up: run a separate 12–24 hour local soak with repeated path changes, resource sampling and recovery-time measurement. Short protocol regression runs cover different acceptance criteria.

### Stage 5 (not planned)

Userspace mode (netstack, modeled on yggstack) with ACL inside ipv6rwc; exit node — a SOCKS5 proxy on a node with the `exit` tag. Not implemented without a separate owner's decision.

### Stage 6. Security hardening (audit 2026-12-04)

Fixes for the findings of the security audit of 2026-12-04 (own code, fork changes in core, packaging, CI; `govulncheck` clean, `go test -race` clean), accepted by the owner on 2026-12-05, plus the owner's decisions of 2026-12-05 on the network layout, DNS, invites and administration (tasks marked "owner's decision"). Threat model: root keys are trusted and do not leak (section 13, item 10). The audit report itself is not kept; this section is the record.

**Findings** (code references are to commit `ecee774`):

| ID | Finding and attack scenario | Decision |
| --- | --- | --- |
| H1 | The handshake signature covers only `blake2b(password)(publicKey)`: no nonce, transcript or channel binding, and TLS skips peer verification. An attacker reads member X's handshake block on any listener and replays it to member Y, which accepts a link "from X" (blackhole of traffic routed via X; Y may drop its real link to X; sessions from arbitrary keys open the M6 surface). The same replay defeats `?key=` pinning on outbound dials by an on-path attacker | 6.1 |
| M1 | A node that is not `active` links with any key and serves its stored manifest to anyone (`ManifestGet`): newly joined and excluded nodes leak the member list | 6.3 |
| M2 | `net add-node --generate-key` printed the node's private key in a plaintext invite passed via argv; scrypt N=2¹⁵ with no passphrase requirements | 6.5 (encrypted invite file, section 5.6) |
| M3 | The daemon runs as root with no sandbox; any parsing bug on internet-, LAN- or member-supplied input becomes a full compromise | 6.12 |
| M4 | One root key is enough to take over the network; a serial of `MaxUint64` blocks further updates | Rejected: root keys are trusted; a serial pushed ahead by mistake is fixed with `trust reset` |
| M5 | A root key holder can route public DNS names (`base_domain`, `domains`) to the mesh on every node | Rejected: root keys are trusted; external domains are a feature (section 7.8) |
| M6 | Each ext message spawns a goroutine and a rate-limit entry per sender key before the membership check; keys are free, so a non-member floods `n.mu` and stalls gossip, NAT and timers | 6.2 |
| M7 | UPnP/NAT-PMP answers are not validated: a fake SSDP responder in the LAN makes the node publish a victim's IP:port in its signed record, and all members keep dialing it | 6.8 |
| L1 | The beacon key derives from public data and there is no replay protection: a replayed beacon makes nodes dial the attacker's address without key pinning | 6.4 |
| L2 | A `tun.name` with `%` makes the kernel pick another name while nft rules use the configured one: silent fail-open ACL | 6.10 |
| L3 | On an ACL apply failure (compile, `nft -f`, conntrack revocation) the previous, possibly wider table stays | 6.11 |
| L4 | A malicious member steers other nodes' connections: a single TLS observation goes into the signed record, `PunchOffer` aims probes and pinned dials at up to 16 addresses of its choice (including RFC 1918), records make everyone dial arbitrary URIs, and `PeerFilter` misses link-local and `169.254.0.0/16` for resolved names | 6.9 (the `wss` part is obsolete after 6.0) |
| L5 | `net init`/`net sign` trust an existing `root.key` in a possibly shared directory | Rejected: protecting the admin directory is the admin's responsibility |
| L6 | Anyone talking to a node can send a self-signed manifest with a higher serial and raise the "root rotation missed" warning, nudging the operator to `trust reset` | 6.7 |
| L7 | CI supply chain: actions pinned by tag, not SHA; no top-level `permissions:` in `pkg.yml`; base images without digest; `go-version: stable` | Rejected (owner's decision) |

**Not triaged** (informational findings, candidates for a later decision):
- **I1.** The manifest payload is parsed and fully validated (including the O(n²) overlap checks) before the signature is checked. Fix: verify the envelope signers first, then parse the payload.
- **I2.** Manifests and invites have no expiry; a node without a stored manifest accepts any root-signed manifest. Option: `not_after`.
- **I3.** `join` (the invite's root keys and manifest), `trust reset --manifest` and `net verify` verify a file against root keys taken from the same file (trust on first use). Option: print root fingerprints and ask for confirmation; document it.
- **I4.** Membership in the `yggtail` group (socket `0660`) equals full control of the daemon: upstream `addPeer`/`removePeer` stay available (`addPeer` checks the URI with `validatePeer`, section 11, item 11, but `removePeer` can drop any configured dial), and the `interface` field (`Sintf`) is not checked by `validatePeer`. Option: validate `Sintf` or remove these handlers; document the group as operator-equivalent.
- **I5.** Minor: `--passphrase-file` permissions are not checked and `\r` is not trimmed, SIGTSTP during the passphrase prompt may leave the terminal without echo; keys with permissions wider than `0600` only produce a warning; the deb has no `prerm`/`postrm`, so instances keep running after removal; `contrib/docker/entrypoint.sh` is an unused upstream leftover; upstream debug handlers (`getPeers`/`getTree` via `typeProtoDebug`) answer anyone with an ironwood session and reveal the topology.

Order: 6.0 → 6.15 → 6.1 → the remaining tasks in table order (6.2–6.14, 6.16–6.22). 6.0 goes first so that 6.1 and 6.9 do not have to handle WebSocket. 6.15 changes every address and name in tests, so it comes right after 6.0. 6.1 comes before 6.3, 6.4 and 6.9 because they rely on key pinning that actually proves key possession.

| # | Finding | Task | Check |
| --- | --- | --- | --- |
| 6.0 | — (owner's decision, 2026-12-05) | Remove WebSocket support (section 7.5): `ws`/`wss` are rejected in `listen`, `advertise`, `--bootstrap`, `connect`, invites and endpoint records like `tcp`; drop the ws listener startup check and warning, wss default-port handling and the `wss` slot in happy eyeballs (`src/yt/config`, `src/yt/invite`, `src/yt/endpoints`, `src/yt/linkmgr`, `src/yt/node`); update `default.hjson` and the README with the SNI passthrough recipe. No core changes: upstream ws code stays but is never reached | unit: `config check` rejects `ws://` in `listen` and `wss://` in `advertise`; `join` rejects an invite with a `wss` bootstrap; a received record with a `wss` endpoint is accepted without it. Test bench: a node behind nginx `stream` + `ssl_preread` sharing 443 with an HTTPS site is reached via `tls://<name>:443` |
| 6.1 | H1 | Core item 10 (authenticated link handshake) and the per-key inbound limit in core item 1. `cmd/yggtail` enables both. Bump the yggtail link protocol: nodes without item 10 cannot link with nodes that have it | unit in `core`: a replayed metadata block from a real member is rejected inbound and outbound for `tls` and `quic`; a TLS relay between two members fails on the binding; a fifth inbound link with one key is closed; without the option, upstream tests pass. Test bench: stage 1–4 regression |
| 6.2 | M6 | Core item 3: membership check before the rate-limit map, bounded handler pool. In `node.receive`, the membership check comes before `GetPeers` | unit: ext messages from 10 000 non-member keys create no goroutines and no rate-limit entries; with a full queue, messages are dropped and `n.mu` is not contended |
| 6.3 | M1 | Section 7.2, `pending` row: with a stored manifest, links and `ManifestGet` only for its member keys. `?key=` in bootstrap URIs (5.6, 7.4, 9.2) | unit: a pending node with a stored manifest rejects a non-member outbound link and does not answer its `ManifestGet`; a pending node without a manifest dials an unpinned bootstrap; a pinned bootstrap with a wrong key fails. Test bench: join with a pinned bootstrap |
| 6.4 | L1 | Beacon v2 (section 6.4): the sender's key inside the encrypted part, dial with `?key=`, only member keys are dialed | unit: encode/decode, a v1 beacon is ignored, a beacon with a non-member key is not dialed; test bench: isolated L2 scenario from stage 3, a replayed beacon from another address yields no link |
| 6.5 | M2 | Invite files (section 5.6, 9.1–9.4; section 15, item 68): always encrypted (scrypt N=2¹⁶ in the JSON header, passphrase ≥ 8 characters entered twice), the signed manifest and the node name inside, the node key optional; `net add-node` only edits and signs (with `--generate-key` the key goes to `keys/<name>.key`); `net invite --name N` writes `<name>.invite` for any node in `network.signed`, including the key from `keys/` if present; `join <file\|->` with the passphrase from the TTY or `--passphrase-file`. Remove the invite strings (`yggtail://join/`, `join-enc`), `join --manifest` and the old keyless `net invite` | unit: file round-trip and KDF bounds; a short passphrase is refused; a wrong passphrase, a manifest signed by a key outside `root_keys`, a foreign id, a node key that differs from `name` in the manifest, `--key` with a keyed invite and a missing `--key` with a keyless one are errors; a file over 128 KiB is refused; `join -` reads the file from stdin and the passphrase from the TTY. `net invite` for a node missing from `network.signed` is an error; `remove-node` deletes `keys/<name>.key`. Test bench: the first node and the stage 3 nodes join by invite files and start `active` |
| 6.6 | M4 | ~~Serial bound~~ Rejected (owner's decision, 2026-12-05): root keys are trusted, and a serial pushed far ahead by an admin mistake is fixed with `trust reset` | — |
| 6.7 | L6 | Replace the `stale-trust` flag with the "missed rotation" record (section 7.1): counted only for envelopes from member keys of the current manifest, never without a manifest, no 10-minute threshold; `getStatus` field `missed_rotation`; neutral log text | unit: an unknown-signer manifest from a non-member is not recorded, from a member it is; accepting a manifest with serial ≥ the recorded one clears it |
| 6.8 | M7 | Section 7.6: gateway must be the default-route gateway (including the `Location` host), external IP must be public unicast and match an IP observed by a member | unit with a fake IGD: a foreign gateway, a private external IP and an unconfirmed IP are not published; test bench: the miniupnpd scenario from stage 4 still publishes the mapping |
| 6.9 | L4 | TLS observations from ≥ 2 observer IPs; private and CGNAT punch candidates only from our local prefixes; link-local and `169.254.0.0/16` in `PeerFilter` after resolution (the `wss` path and proxy rules are obsolete after 6.0) | unit for each rule; test bench: hole punching and `tls` `advertise` behind SNI passthrough still pass |
| 6.10 | L2 | `tun.name` matches `^[A-Za-z0-9_.-]{1,15}$` (config validation); nft rules use the actual interface name returned after creation | unit: `ygg%d`, `\x01`, 16 characters are rejected by `config check` |
| 6.11 | L3 | On any ACL apply failure (compile, `nft -f`, conntrack revocation) install the "deny-all" table, retry every minute, report `acl: error` | unit with a failing fake `nft`: the deny-all table is applied; test bench: a broken `nft` binary leaves the node closed, recovery restores the manifest ACL |
| 6.12 | M3 | systemd sandbox (`NoNewPrivileges`, `ProtectSystem=strict` with `ReadWritePaths=/var/lib/yggtail /etc/yggtail /run/yggtail -/etc/resolv.conf`, `ProtectHome`, `PrivateTmp`, `ProtectKernel*`, `ProtectControlGroups`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK`, `SystemCallFilter=@system-service`, `LockPersonality`, `MemoryDenyWriteExecute`, `RestrictNamespaces`, `RestrictSUIDSGID`); `ExecStartPre=+modprobe tun`, `ExecStopPost=/usr/bin/yggtail dns restore --id %i`; OpenRC and BusyBox call `yggtail dns restore` in `stop`. OpenRC: `capabilities` and `no_new_privs`. Docker: documented run flags (`--cap-drop ALL --cap-add NET_ADMIN --cap-add NET_BIND_SERVICE --security-opt no-new-privileges`). BusyBox: documented as unsandboxed. A dedicated user is out of scope | test bench: under systemd and OpenRC the node creates tun, applies nft, revokes conntrack, registers DNS in resolved and stops cleanly; `systemd-analyze security yggtail@<id>` is recorded |
| 6.13 | — (owner's decision, 2026-12-05) | DNS rework (section 7.8; supersedes the regex, `all` mode and `system` parts of tasks 2.4–2.6): remove `re:` entries, the regex suffix derivation and the public TLD list (`src/yt/manifest/suffix.go`); remove `all` mode and `~.`; `dns.systemd_resolved` is replaced by `dns.system: "resolved" | "resolv.conf" | "off"` (`"resolved"` default, `join` writes `"off"` without resolved); `"resolv.conf"` mode with backup, marker, refusal rules, 30 s reclaim, restore and `yggtail dns restore`; `dns.nameservers` is a plain list of addresses that replaces `network.nameservers` when not empty; remove the `network`/`system` keywords and the `resolv.conf` reader; register the two reverse zones of the network; synthetic SOA for `base_domain` and the reverse zones; new `net sign` errors and warnings (section 5.3), including `domains` entries under `base_domain`, `ip6.arpa` or `in-addr.arpa`; update `default.hjson` and the README (resolv.conf and dnsmasq/unbound recipes). | unit: matching table of 7.8 (exact name only itself, wildcard not its suffix, `x.git.example.com` and `media.home` forwarded); upstream selection (local list replaces network list, empty → SERVFAIL); reverse zone names for several ids; `net sign` rejects `re:`, a duplicate wildcard, a mesh nameserver, `git.<base_domain>`, `*.<base_domain>`, `*.ip6.arpa` and `x.in-addr.arpa` in `domains`, warns on a single-label wildcard; NXDOMAIN and NODATA in `base_domain` and the reverse zones carry the SOA with the manifest serial, NODATA for a `domains` name has none; template sync test. Test bench: with resolved, `getent hosts <node address>` returns the node name and `resolvectl domain` lists both reverse zones; without resolved and with `/etc/resolv.conf` pointing to the node, network names and `dig example.com` resolve, and after stopping the node external names still resolve via the second `nameserver`; in `"resolv.conf"` mode the file is taken over, reclaimed after an external rewrite, restored on stop, restored by `ExecStopPost` after `kill -9`, and not taken over when it is a symlink, the port is not 53 or upstream is empty |
| 6.14 | — (owner's decision, 2026-12-05) | Stored manifest without signature re-verification (section 4.3, step 5; section 15, item 55): remove the rotation receipt (`Receipt`, previous signer and hash) from the trust state and its revalidation path in `src/yt/trust` | unit: after a rotation manifest signed only by a removed root key, a restart keeps the node `active`; a crash between writing `trust.json` and `manifest.signed` restarts with the previous manifest; a truncated or wrong-id `manifest.signed` is ignored and the node starts in `pending`; `trust reset --manifest` still verifies the file against its own `root_keys` |
| 6.15 | — (owner's decision, 2026-12-05) | Address scheme v2 (section 7.3, core item 7): 24-bit random network id (`^[0-9a-f]{6}$`) in the manifest, invites, `trust.json`, CLI, paths, tun/nft/socket names and the beacon key; `address.SetNetwork` with hash-derived node addresses and subnets, `/32` route; filters switch from `fd5a::/16` to the prefixes of this machine's networks plus `200::/7`; default port `0x5a00 + <last byte of id>`; reverse zones `0.`/`1.` + id nibbles; `net sign` rejects address and subnet collisions; regenerate the nft golden file (section 7.7). No compatibility with the old scheme: there are no deployed networks | unit in `address`: `NodeAddr`/`NodeSubnet` vectors, `IsValid` for types 0, 1 and a reserved type, a repeated `SetNetwork` panics, upstream tests pass without it; unit: `net init` produces a valid random id, `net sign` reports an address and a subnet collision (forced via a test hook), reverse zone names, filters reject addresses of another local instance. Test bench: stage 1–4 regression with two instances on one machine |
| 6.16 | — (owner's decision, 2026-12-05) | yggtail never manages services (section 9.3): remove `--no-start` and the `systemctl` / `rc-update` / `rc-service` calls and the OpenRC link creation from `join` (`cmd/yggtail/instance.go`); keep init system detection only to print the start commands; README: start, stop and removal commands for systemd, OpenRC and BusyBox | unit: `join` with fake `/run/systemd/system` and `/run/openrc` executes no commands and prints the matching start commands; `--no-start` is a usage error. Test bench (`test/init/`): after `join` and the printed commands, two instances start, restart and stop under all three init systems |
| 6.17 | — (owner's decision, 2026-12-05) | Show own endpoints (section 6.5.1): on every change of the endpoint set, log each endpoint at `info` as a bootstrap URI with `?key=<own key>`, `source` and `scope`; warn on an empty set; add `endpoints` to `getStatus` and to `yggtail status` | unit: a change of the set produces one log block with URIs that parse as valid bootstrap hints pinned to the node key; an unchanged rebuild logs nothing; `scope` is `public` for a global IP and a DNS name and `lan` for RFC 1918 and ULA. Test bench: `pub1` logs and shows `quic://203.0.113.5:<port>?key=…` with `scope=public`, and an invite built from it lets a new node join |
| 6.18 | — (owner's decision, 2026-12-05) | `net init` creates `admin.hjson` from an embedded commented template with `bootstrap: []` if the file does not exist (section 9.2) | unit: `net init` in an empty directory writes `admin.hjson` that parses to an empty bootstrap list; an existing `admin.hjson` is left byte-for-byte unchanged; `net add-node` with the fresh file warns about missing bootstrap addresses |
| 6.19 | — (owner's decision, 2026-12-05) | `net add-node --address A` (section 9.2): expand the shorthand, pin `?key=<node key>`, append to `admin.hjson` `bootstrap` without duplicates and with comments preserved; exclude them from the node's own invite and include them in all others; `net remove-node` drops `bootstrap` entries pinned to the removed key | unit: `--address 203.0.113.5` adds a quic and a tls URI on the default port with `?key=`; `--address vpn.example.com:443` and `--address tls://vpn.example.com:443` expand as specified; a loopback, link-local or mesh address is rejected; repeating the command adds nothing; after `add-node pub1 --address …` and `add-node pub2 --address …`, the invite of `pub1` lists only `pub2` and the invite of `pub2` only `pub1`; `remove-node` removes them and keeps unrelated entries and comments |
| 6.20 | — (owner's decision, 2026-12-05) | Manifest push before linking (section 6.7) and core item 12: ALPN `yggtail-manifest-v1` on `tls` and `quic` listeners, server handler with the acceptance rules of 7.1 and the limits of 6.7, client push from linkmgr and the bootstrap dialer while the node has no links; node addition without `net publish` in the README and `docs/usage.md` | unit in `core`: a push connection never reaches the link handshake; a client with a wrong expected key aborts before sending. Unit: a newer root-signed manifest is accepted (verdict 0) and announced; an older one gives 1; a foreign signature, a wrong id and an oversized envelope give 2 and enter the rejected cache; no missed rotation is recorded; the second push from one IP within 10 s is closed; an unpinned hint gets no push. Test bench: `net add-node` + `net invite` + `join` on a new node without `net publish` gives a link to `pub1` within 10 s and the new serial on all nodes within 90 s; a node with an unpinned-only invite does not push |
| 6.21 | — (owner's decision, 2026-12-05) | `net publish` from the admin machine over the push protocol (section 6.7, "Admin push"; section 9.2): destinations from `admin.hjson` or `--to`, pinned keys only, ephemeral client TLS key, per-destination verdicts; the old behavior moves to `net publish --local` | unit: with a fake server, a pinned destination receives the envelope and its verdict is printed; a server proving another key gets nothing; unpinned URIs are skipped with a warning; exit codes 0 and 3. Test bench: from the bench host (not a node) `net publish` after `net remove-node` makes the removed node lose its links within 90 s, with no `scp` and no `ssh`; `net publish --local --wait` still works on a node |
| 6.22 | — (owner's decision, 2026-12-05) | Checks before `net invite` and `net publish` (section 9.2, "Signing and checks per command"): verify `network.signed` (signature by its own `root_keys`, schema, id equal to `network.hjson`); refuse when `network.hjson` differs from the signed payload, `--force` to override; `net publish <other file>` skips the second check | unit: a corrupted signature, a manifest of another network id and an invalid schema are refused by both commands even with `--force`; editing an ACL rule in `network.hjson` without `net sign` makes both refuse with the `net sign` hint; after `net sign` both pass; `--force` invites and publishes the last signed manifest; comments and formatting changes in `network.hjson` alone are not reported as unsigned edits |

**Stage 6 acceptance:**
- All audit scenarios for H1, M1, M6 and L1 are reproduced as tests and fail closed.
- The stage 1–4 regression and both four-node NAT scenarios pass with address scheme v2, including two instances on one machine (task 6.15).
- The test bench checks of tasks 6.0 (SNI passthrough behind nginx), 6.11 (broken `nft`), 6.12 (sandboxed service) and 6.13 (all three `dns.system` modes, including restore after `kill -9`) pass.
- The nft golden files (section 7.7) and the template sync test (section 8) are regenerated and green.
- Compatibility with builds before stage 6 is not required: no node is deployed yet (section 15, item 64). `test/upgrade/run.sh` is run only between two stage 6 builds.
- Adding a node on the test bench takes `net add-node`, `net invite` and `join` only, and removing one takes `net remove-node` and `net publish` from the bench host, with no file copied to a node (tasks 6.20–6.21).
- README and `docs/usage.md`: invites are encrypted files with the manifest inside, adding nodes without publishing, `net publish` from the admin machine, `admin.hjson`, bootstrap key pinning, sandbox and Docker flags, WebSocket removed and the SNI passthrough recipe, DNS without regular expressions and `all` mode, the `/etc/resolv.conf` and dnsmasq/unbound recipes.

### Stage 7. Security hardening (audit 2026-12-05)

Fixes for the security audit of 2026-12-05 (revision `a0e101b`; `govulncheck`, `go vet` and `go test -race` clean). Only findings whose fix is local and changes no behavior in legitimate setups are taken; the rest of the report is not acted on. Threat model as in section 13, item 10.

**Findings** (code references are to commit `a0e101b`):

| ID | Finding and attack scenario | Task |
| --- | --- | --- |
| A1 | The nft `input` chain filters only `iifname <tun>` with policy `accept`. Linux accepts a packet for any local address on any interface (weak host model), so a host on the same L2 segment (an excluded former member, a guest member whose ACL allows only some ports, a neighbor on hotel Wi-Fi) adds a route to the network prefix via the node's link-local address and reaches every service on the node address directly through `eth0`, bypassing membership, the manifest ACL and key revocation. The DNS resolver is not affected (`localClient`) | 7.1 |
| A2 | The upstream `addPeer` handler passes the `interface` argument (`Sintf`) to core unchecked, and `peerAllowed` admits any link-local address when `Sintf` is set without calling the yggtail `PeerFilter`. A `yggtail` group member makes the root daemon keep dialing an arbitrary `fe80::` host and port on any interface, including interfaces excluded from multicast (section 13, item 7; stage 6 finding I4) | 7.2 |
| A3 | `EndpointRecords` accepts up to 250 records and runs `endpoints.Verify` (envelope parse and Ed25519) for each before the `seq` check, under `n.mu`. A malicious member resends one known record ~160 times per 60 KiB message at 50 messages/s and holds `n.mu` for over half of every second, stalling `tick`, gossip, NAT and other members' ext messages | 7.3 |
| A4 | The systemd unit leaves `/dev` open: a root process opens `/dev/sd*` (`root:disk 0660`) without `CAP_DAC_OVERRIDE`, so code execution in the daemon becomes raw disk writes and an escape from the sandbox. `/etc/yggtail` is writable although only `join` writes there | 7.4 |
| A5 | The Docker build context has no `.dockerignore`: `COPY . .` sends `.git` and any local `root.key`, `keys/` or `*.invite` of a working copy to the builder stage and the build cache | 7.5 |

Order: table order. 7.1 first: it is the only finding reachable by a non-member.

| # | Finding | Task | Check |
| --- | --- | --- | --- |
| 7.1 | A1 | The node address is reachable only through tun (section 7.7, section 13, item 16): the `input` chain of both the "deny-all" and the manifest table gets `iifname != { "lo", <tun> } ip6 daddr <node address> drop` before the jump to `in_ygg`. Only the node address `/128` is matched, not the network prefix or the node subnet: a subnet router may carry addresses of its `/64` on the LAN side, and forwarding from the LAN into tun is the subnet router feature (section 7.2). Regenerate both golden files | unit: both generated tables contain the rule with the actual interface name and node address. Test bench: from a neighboring namespace on a shared veth with a route to the network prefix via the node, TCP to a port open on the node address times out, while a member allowed by the ACL still connects through tun; a second instance on the same machine cannot reach the first instance's address through its own tun |
| 7.2 | A2 | `addPeerHandler` rejects a non-empty `interface` (section 11, item 11). The link-local exemption in `peerAllowed` stays for the multicast path; `connect` remains the yggtail way to add a hint | unit: `addPeer` with `interface` set returns an error and nothing is dialed; `addPeer` without it behaves as before (`test/netns/nat_fixture.sh` uses it that way) |
| 7.3 | A3 | In the `EndpointRecords` handler (`src/yt/node/discovery.go`), at most one record per key per message: the `member` callback passed to `endpoints.Verify` also refuses a key already seen in this message, so repeated copies are dropped before the signature check. No change to `Verify`, locking or the wire format | unit: a message with 200 copies of one valid record performs one signature verification; a message with records of different members still saves each newer one |
| 7.4 | A4 | `contrib/systemd/yggtail@.service`: add `DevicePolicy=closed` and `DeviceAllow=/dev/net/tun rw`; drop `/etc/yggtail` from `ReadWritePaths` (the daemon and `dns restore` only read it). Update the sandbox paragraphs of the README and `docs/usage*.md`. OpenRC and BusyBox unchanged | test bench (`test/init/`): under systemd the node creates tun, applies nft, revokes conntrack, registers DNS in resolved, takes over and restores `/etc/resolv.conf`, and stops cleanly; `systemd-analyze security yggtail@<id>` is recorded |
| 7.5 | A5 | Add `.dockerignore` as an allowlist: only `go.mod`, `go.sum`, `cmd/` and `src/` enter the context, and `*.key`, `*.invite` and `*.signed` are excluded inside them too (a `keys/` pattern would also drop the `src/yt/keys` package). The `test/*` benches build from their own directories and are not affected | the root `Dockerfile` still produces a working image; a `root.key`, a `*.key` under `src/`, an invite and a signed manifest placed in the tree are absent from the build context |

**Stage 7 acceptance:**
- The A1 scenario is reproduced on the test bench and fails closed (`TestACLInterfaceBinding`, which also checks that an address of the node subnet on the LAN side stays reachable from the LAN); the stage 1–4 regression passes.
- Unit checks of 7.2 and 7.3 pass; nft golden files are regenerated and green.
- The sandboxed service check of 7.4 passes; README and `docs/usage*.md` match the unit file.

## 13. Security invariants

1. A node never establishes a link with, accepts packets from, or processes ext messages (except `0x01–0x03` in `pending` and `ManifestGet` from a just-removed node for 10 s, section 7.2) from a key that is not in the accepted manifest. The only input taken from a non-member before linking is one manifest envelope over the push protocol (section 6.7), accepted solely by the rules of section 7.1.
2. A manifest is accepted only if signed by a key the node trusts at the time of acceptance, with a matching id and a higher serial.
3. Private keys (node, root, from invites) never end up in logs, the admin API or `--json` output. Key files have permissions `0600`, state directories `0700`. Reading a key with permissions wider than `0600` produces a warning.
4. Secrets (MAC, AEAD) are compared only in constant time (provided by the libraries; there are no manual `bytes.Equal` comparisons of secrets).
5. All input data from the network is size-limited (sections 5 and 6) before JSON parsing.
6. tun is never up without an nft table (with `firewall: "nftables"`): at startup the "deny-all" table is installed first, and if installing it fails the node does not start; if applying the manifest ACL fails, the "deny-all" table remains; on shutdown tun is brought down before the table is removed.
7. No outgoing link is ever established to addresses forbidden by `PeerFilter` and the endpoints filter.
8. There are no plugins, no code execution and no regular expressions from the manifest.
9. Timeouts on everything network-related: handshake 10 s, ext request 10 s, DNS upstream 2 s.
10. Threat model (owner's decision, 2026-12-05): root keys are trusted and are assumed not to leak; protecting `root.key` is the admin's responsibility. Attacks that require a root key are out of scope. Everything else (non-members on the network or LAN, a malicious member, local users on a node) is in scope.
11. A link is established only after the peer proves possession of its key with a signature over fresh nonces from both sides, bound to the TLS channel where the node terminates TLS (section 11, item 10). A replayed handshake never yields a link.
12. A node that is not `active` and has a stored manifest links with and answers `ManifestGet` only for member keys of that manifest.
13. Ext messages from keys rejected by `KeyFilter` are dropped before any per-key state or goroutine is created; ext handling runs in a bounded pool.
14. Invites are always encrypted with a passphrase; neither a private key nor the manifest travels in a plaintext invite.
15. The DNS resolver never answers queries from other machines (section 7.8), with or without nftables; it is not an open resolver.
16. Traffic from tun is accepted only for the node's own address and subnet (section 7.7); other addresses of the machine are never reachable through the network, even from allowed sources. From stage 7 (task 7.1), the node address is reachable only through tun and `lo`, never from another interface.
17. A node pushes its manifest only to a destination that proves, in the TLS handshake, the member key it expects (section 6.7).

## 14. Test bench (`test/netns/`)

- Bash scripts using `ip netns`, `ip link` (veth), `nft`. Running requires root. The owner runs the bench locally (stage 0 status); a hosted CI run would use `sudo` on `ubuntu-latest`.
- Go tests with the `netns` tag (`sudo go test -tags netns ./test/netns/...`) bring up the topology, run `yggtail run` in the namespaces and check the scenarios.

Topology:

```
        ns "inet" (public segment 203.0.113.0/24, bridge)
         │            │                │
     pub1 (node)   natA (router)    natB (router)
                     │ LAN 192.168.1.0/24   │ LAN 192.168.2.0/24
                   a1, a2 (nodes)         b1 (node)
```

- **cone NAT:** `masquerade persistent`. Preserves the port and gives endpoint-independent mapping.
- **symmetric NAT:** `masquerade random`. A new port for each destination.
- **UPnP:** `miniupnpd` in `natA` (task 4.3).
- **Isolated L2** for multicast: `a1`, `a2` with `natA` disabled.
- **systemd-resolved** for tasks 2.0, 2.6 and 6.13: a separate container (`test/resolved/`).
- **Other benches:** `test/router/` (miniupnpd router, task 4.3), `test/init/` (systemd, OpenRC and BusyBox containers, tasks 1.11 and 6.12; `YGGTAIL_APK=` checks OpenRC with the Alpine package), `test/upgrade/run.sh old.deb new.deb` (package upgrade, downgrade and restore; protocol break check of stage 6), `test/proxy/` (nginx `stream` + `ssl_preread` front sharing 443 with an HTTPS site, task 6.0).
- **To add in stage 6:** ~~an nginx `stream` + `ssl_preread` front for `pub1` sharing 443 with an HTTPS site (task 6.0)~~ done as the container bench `test/proxy/` (section 15, item 76); a second instance with another network id on the same namespaces (task 6.15); a `"resolv.conf"`-mode node without resolved (task 6.13); the bench host acting as the admin machine without being a node, for invites, manifest push and `net publish` (tasks 6.5, 6.20–6.22).
- The stage scenarios from section 12 are written as separate tests and run locally before each stage is accepted.
- `test/netns/docker.sh [test flags]` runs the netns bench as root inside a privileged container (no systemd in it), for a bench host with Docker but without root (section 15, item 77).
- **systemd guests never run with `--privileged`** (`test/init`, `test/resolved`, `test/upgrade`): a privileged container shares the host's `/dev`, and its systemd takes over the host console and kills the desktop session. They run with `-t`, `--cap-add SYS_ADMIN`, `--cgroupns private` and an entrypoint that remounts the private cgroup tree read-write; getty, logind and vconsole units are masked (section 15, item 78).

## 15. Assumptions made during detailing

Decisions that were not discussed separately but were made while preparing the specification. They can be revisited before the corresponding stage starts.

1. A single binary `yggtail` (daemon and CLI). The upstream Go module is not renamed.
2. TOFU and `join --bootstrap` are removed (owner's decision): nodes join only via an invite. (`join --manifest` for the first node was removed by item 68.) The daemon always starts with a ready `trust.json`.
3. Ext messages are a single type `0x80` with subtypes and a JSON body. The limit is 60 KiB, so the manifest payload is no more than 40 KiB (~54 KiB after base64). List responses are split into several messages.
4. Key fingerprint: 20 base32 characters (RFC 4648, a–z and 2–7) of SHA-256, in groups of 4.
5. The beacon has not only a MAC but also encryption of the port (AEAD XChaCha20-Poly1305), so that beacons cannot be linked to each other by port.
6. The resolver always listens on the node address (port 53 or `auto:<port>`) and answers only queries from its own machine; an ACL rule additionally closes the port to the network. The `127.90.<id>.53` option was rejected: resolved cannot reach a loopback server through a socket bound to tun.
7. For names from the manifest we answer only AAAA with the node address. Subnet addresses are not served in DNS (this used to be an option).
8. After an ACL change, only conntrack entries forbidden by the new rules are deleted; new TCP without SYN is dropped. The limitation for UDP is described in section 7.7.
9. The `acl` field is mandatory (owner's decision); `net init` writes an "allow-all" rule. An empty array means everything is denied.
10. Hole punching: the client is the side with the smaller key; probe packets are non-QUIC (first byte `0x00`).
11. UPnP: if the port is taken, +1…+9 are tried, then `AddAnyPortMapping`. PCP is not implemented.
12. Integration with resolved and nftables is via `resolvectl` and `nft`, without D-Bus and nftables netlink libraries.
13. The local Debian test bench (systemd-resolved 252.39, task 2.0) confirmed that a link with `~.` receives unmatched queries exclusively over a default-route-only link. Resolvers on the local tun address answered on port 53 and via `[addr]:5353`. With `~.` on two links, both received the same query; the first successful answer was returned. The same bench verified the running DNS server in `domains`, `all` and `off` modes (task 2.6), routing updates after manifest changes, and cleanup after shutdown. Run `test/resolved/run.sh` to repeat the probes. (The `~.` and `all` mode findings are historical after item 54; the routing and tun-address findings still hold.)
14. ~~WebSocket: a `ws` listener behind a reverse proxy, announced as `wss://`.~~ Superseded by item 53.
15. Duplicate links (including from blind beacons) are closed by the node with the larger key: it closes its own outgoing links when an incoming one exists.
16. Bootstrap hints are stored in `peers.cache.bootstrap` (up to 8), survive restarts and are used only when there are no links.
17. The admin API is accessible only to root and the `yggtail` group.
18. Known limitation: there is no synchronization between multiple admins. (The former "two networks with the same id cannot coexist on one machine" practically disappears with the random 24-bit id, item 57.)
19. ~~DNS: routing domains with regex suffixes and `~.` in `all` mode.~~ Superseded by item 54.
20. Unencrypted TCP is not used at all (owner's decision): neither as a listener, nor in endpoints, nor for outgoing connections.
21. Proxies for outgoing connections are not supported (owner's decision): neither a config parameter nor `ALL_PROXY`/`NO_PROXY`; the `socks`/`sockstls` schemes are forbidden.
22. ~~Upstream DNS via `dns.nameservers` with the keywords `network` and `system`.~~ Superseded by item 54.
23. The manifest field `network.dns` is renamed to `network.nameservers` (owner's decision), for consistency with `dns.nameservers` in the local config.
24. ~~`dns.systemd_resolved: "all" | "domains" | "off"`.~~ Superseded by item 58: `dns.system`.
25. The ACL gets the `subnet:*` selector — subnets of all nodes; "allow all" = `to: ["*", "subnet:*"]`. The rule from `net init` opens only nodes, not subnets.
26. Until a subsystem is implemented, its config fields have no effect; in stage 1 only `firewall: "none"` is allowed (section 12).
27. The commented local config template is part of the product (owner's decision): `src/yt/config/default.hjson` via `go:embed`; `join` creates the config from it, `config default` prints it; a test keeps the template in sync with `config.Default()`.
28. Endpoint records are forwarded immediately upon receiving a new record (to all neighbors except the source), like the manifest; the periodic `EndpointDigest` is a safety net.
29. A node removed from the manifest receives the new manifest before its links are closed: links with it are kept for up to 10 s until it requests and receives `ManifestData` (owner's decision, section 7.2).
30. `ManifestData` is processed only as a response to the node's own `ManifestGet`; unsolicited envelopes are dropped (owner's decision, section 6.2).
31. Own beacons are dropped by source address (the machine's interface addresses), since the v1 beacon contains no key (section 6.4). Beacon v2 (task 6.4) also drops them by key.
32. Only core, ipv6rwc and tun use the global address scheme; `src/yt/*` code computes addresses with pure functions taking an explicit network id. For `address` tests — `resetNetworkForTest()` (section 7.3; was `resetPrefixForTest()` before item 57).
33. The ACL rule that closes the DNS resolver to the network uses the actual node address and resolver port and is generated only with `dns.enabled: true` (section 7.7).
34. A node's readiness for hole punching is announced by the `punch` field in the endpoint record (owner's decision, section 5.4).
35. Decryption of beacons by members and removed nodes (they know the root public key) is an accepted limitation (owner's decision, section 6.4).
36. The upstream init systems are supported: systemd, OpenRC, BusyBox init (owner's decision). ~~`join` detects the system and starts the node through it.~~ Changed by item 63: `join` only prints the start commands for the detected system.
37. systemd-resolved is not required; the integration is the explicit field `dns.system` (item 58). `join` sets `"off"` in the new config if resolved is not found.
38. Default is `dns.system: "resolved"` (owner's decision, like Tailscale's split DNS): only the network's domains go to the resolver, the machine's other DNS does not depend on yggtail.
39. ~~Regex suffix derivation and the public TLD list.~~ Superseded by item 54.
40. `config check` accepts either an explicit file or an instance ID. `config default --json` prints the effective defaults as a JSON object.
41. ~~The node records the previous signer and the accepted envelope hash to revalidate a rotation manifest after restart.~~ Superseded by item 55.
42. A second initial manifest announcement four seconds after a link appears lets the encrypted session finish establishing before waiting for periodic reconciliation.
43. The firewall also drops new TCP packets without SYN on mesh-bound output and forwarded egress. This prevents a server keepalive from recreating a revoked conntrack flow in the reverse direction.
44. Until a peer first advertises its serial, repeat the initial Have after session establishment. Exchange endpoint digests on activation and convergence to recover records missed while pending.
45. Direct-link activity sampling discounts control traffic by checking traffic at the IPv6 packet boundary. Gossip alone cannot keep an idle direct link open.
46. ObservedResp optionally carries a transport array `t` parallel to the addresses in `a`. This associates each observed port with its transport when peers have multiple link types. Untyped observations are usable when the link type is unambiguous.
47. Root keys are outside the threat model (owner's decision, stage 6). Consequently there is no k-of-n root threshold, `base_domain` and external `domains` keep their routing behavior, and `net init`/`net sign` keep trusting an existing `root.key`.
48. The authenticated link handshake is one mechanism for all transports: a challenge-response signature in the metadata exchange. The channel binding is a TLS exporter for `tls` and `quic`, the only transports after item 53. This breaks link compatibility with earlier yggtail builds; the whole network is upgraded together (owner's decision).
49. ~~Invites stay a command-line argument; two formats (plaintext keyless, `join-enc2` with a key).~~ Superseded by item 68. Still valid: scrypt N=2¹⁶ (64 MiB, the ceiling for small routers); `join-enc` v1 and `--insecure` are dropped.
50. ~~The serial bound is 7 days ahead of `max(local time, current serial)`.~~ Removed (owner's decision, 2026-12-05): there is no serial bound.
51. Beacon replay protection relies on key pinning (stage 6, task 6.4), not on timestamps or signatures in the beacon.
52. ~~`wss` paths in endpoint records are restricted in charset and length.~~ Superseded by item 53: endpoints have no path.
53. WebSocket (`ws`, `wss`) is removed (owner's decision, 2026-12-05, task 6.0). Its only purpose was to sit behind a reverse proxy; `tls` with SNI passthrough covers that, keeps TLS end-to-end with channel binding and needs no trusted proxy–node segment. Lost: hosting behind an HTTP-only CDN or proxy. Upstream ws code in core is left untouched and unreachable.
54. DNS rework (owner's decision, 2026-12-05, task 6.13). Regular expressions in `domains`, the regex suffix derivation, the public TLD list and `all` mode (`~.`) are removed; `domains` holds exact names (only that name) and wildcards (names under the suffix, not the suffix). The forwarder stays so that minimal systems can point `/etc/resolv.conf` at the node: upstream is `network.nameservers` from the manifest, or the local `dns.nameservers`, which replaces it when not empty; the `system` keyword and reading `resolv.conf` are removed. `dns.systemd_resolved` became `dns.system` (item 58); with `"resolved"` the network's domains and the two reverse zones of the network (section 7.3) are registered, so PTR lookups for network addresses reach the resolver and do not leak to external DNS.
55. A stored `manifest.signed` is not re-verified at startup (owner's decision, 2026-12-05, task 6.14). It was verified when accepted, and the state directory is `0700` root, whose compromise is out of scope anyway. This removes the rotation receipt of item 41 and makes a crash between the two writes of section 7.1 harmless. Envelopes received from the network, manifests inside invite files and files passed to `trust reset --manifest` are always verified.
56. The `stale-trust` state is replaced by a "missed rotation" record in `status` (owner's decision, 2026-12-05, task 6.7): same information, no threshold, timer or extra state.
57. Address scheme v2 (owner's decision, 2026-12-05, task 6.15): `fd` + 24-bit random network id + 4-bit type (0 nodes, 1 subnets) + hash bits of the key, network `/32`. The former `fd5a:<id><ones>` scheme had a fixed marker byte `5a` with no recorded rationale, a 7-bit id (128 networks) and the Yggdrasil "leading ones" byte, which only matters when addresses must resist forgery; here the manifest maps addresses to keys. There are no deployed networks, so no compatibility is kept.
58. `dns.system: "resolved" | "resolv.conf" | "off"` replaces `dns.systemd_resolved` (owner's decision, 2026-12-05, task 6.13). `"resolv.conf"` is Tailscale's direct mode: the node overwrites `/etc/resolv.conf` with only its resolver and `search <base_domain>`, keeps the original under the state directory, reclaims the file every 30 s if something rewrites it, and restores it on stop, on `pending` and via `ExecStopPost` after a crash. The file is rewritten in place so the systemd sandbox needs write access only to that file. It is not taken over when it is a symlink, the resolver is not on port 53 or there is no upstream.
59. Subnet routing behind a node is not configured by yggtail (added while reviewing the plan, 2026-12-05): forwarding, the LAN address, router advertisements and the route to `fd<id>::/32` on LAN hosts are an admin procedure documented in the README (section 7.3).
60. Leaving a network has no command; the README documents stopping the service and deleting the instance directories (section 9.1). Only `node.key` needs a backup (section 5.5).
61. The nft example in section 7.7 follows the generator (`src/yt/acl/firewall.go`) and its golden files: every accept rule matches the node address or subnet as destination, one line per port entry, `auto-merge` sets, and the non-SYN rule also on traffic leaving through tun (item 43). The earlier hand-written example without destination matches and output chain is replaced.
62. `src/admin` is an upstream package changed by the fork (section 11, item 11); the shared QUIC socket, QUIC liveness and link ownership changes are listed under section 11, item 2.
63. yggtail never manages services (owner's decision, 2026-12-05, task 6.16): `join` only prints the start commands for the detected init system; there is no `--no-start` and no `leave` command. Enabling, starting, stopping and removing services is the admin's job, documented in the README.
64. No yggtail node is deployed yet (owner's statement, 2026-12-05): protocols, formats and the address scheme may change without compatibility or migration until the first deployment. The upgrade procedure for a protocol break is not documented.
65. Node key replacement has no command (owner's decision, 2026-12-05): the README procedure of section 9.2 edits `key` in `network.hjson` and swaps `node.key` on the node.
66. `domains` entries may not equal or lie under `base_domain`, `ip6.arpa` or `in-addr.arpa` (owner's decision, 2026-12-05, section 5.3). The resolver answers NXDOMAIN and NODATA in its three own zones with a synthetic SOA so they can be cached (section 7.8); answers for `domains` names carry no SOA.
67. The minimum invite passphrase is 8 characters (owner's decision, 2026-12-05; was 12). Trade-off: whoever intercepts the invite file can brute-force the passphrase offline at about 0.2 s per guess per CPU core (scrypt N=2¹⁶); 8 random lowercase letters take thousands of core-years, a short dictionary word much less. The passphrase travels over a separate channel from the invite.
68. Invites are files, always encrypted with a passphrase, with the signed manifest and the node name inside (owner's decision, 2026-12-05, task 6.5). The first node joins by an invite like any other, so `join --manifest` is removed; the keyless "join first, send the key later" `net invite` is removed (a node that keeps its key runs `keygen` and the admin uses `net add-node --key`); `net invite --name N` re-issues an invite for a node already in the manifest. A joining node is `active` immediately and links only with members. The file format is JSON so it stays readable and extensible; it is read from a path or stdin, which also removes the length limits of a command-line string.
69. A node logs its own endpoints as ready bootstrap URIs with `?key=` whenever they change, and `status` shows them (owner's decision, 2026-12-05, task 6.17), so the admin can fill `admin.hjson` without composing URIs by hand.
70. `net init` creates a commented `admin.hjson` with an empty `bootstrap` list (owner's decision, 2026-12-05, task 6.18), so the admin edits a file instead of creating one.
71. `net add-node --address` writes the node's dialable addresses into `admin.hjson` as pinned bootstrap URIs, and `net remove-node` removes them (owner's decision, 2026-12-05, task 6.19). The admin then rarely needs to copy URIs from `status`.
72. `net add-node` does not write invites; `net invite --name N` is the only command that writes them (owner's decision, 2026-12-05). Several nodes can be added (with `--address`) before any invite is issued, so their invites list each other as bootstrap. Keys from `--generate-key` wait in `keys/<name>.key` in the admin directory.
73. A node delivers a newer manifest to a member by itself before linking, over a separate ALPN connection that never becomes a link (owner's decision, 2026-12-05, task 6.20). The manifest's root signature is what makes it trusted, so the sender's membership does not matter; only pinned, key-proving destinations get a push, so the member list does not leak. Adding a node therefore needs no `net publish`.
74. `net publish` runs on the admin machine and pushes `network.signed` directly to members over the push protocol (owner's decision, 2026-12-05, task 6.21). The manifest is trusted by its root signature, so the admin machine needs no node key and no node; publishing through a node's admin socket stays as `net publish --local`.
75. `net invite` and `net publish` verify `network.signed` and refuse to use it while `network.hjson` has unsigned edits (owner's decision, 2026-12-05, task 6.22), so a forgotten `net sign` cannot ship a stale manifest. The comparison is on the parsed structure, so comments and formatting do not count.
76. The SNI passthrough check of task 6.0 runs in a container bench (`test/proxy/run.sh`, two namespaces `srv` and `cli` plus nginx) rather than on `pub1` of `test/netns/`, so the netns bench host does not need nginx (decision made during task 6.0, like `test/router/`). Both nodes listen on loopback only, so the proxy is the only path; the check also requires the accepted link to show the proxy's address and the website to keep answering on the same port.
77. The netns bench can run inside a privileged Docker container (`test/netns/docker.sh`) when the bench host has Docker but no root (decision made during task 6.15). The container runs only the test binary and the bench scripts; it has its own network namespaces and no systemd.
78. systemd guests of the container benches run without `--privileged` (incident during task 6.15, 2026-12-05): with `--privileged` the guest sees the host's `/dev/console`, VTs and input devices, and starting its systemd closed the owner's GNOME session three times and once powered the machine off. The guests get only `SYS_ADMIN` (to remount their private cgroup tree), `NET_ADMIN` and `/dev/net/tun`; terminal units are masked as a second barrier.
79. Ext message handling (task 6.2): 8 workers and a queue of 256 messages; a message dropped on a full queue still counts against the sender's 50/s limit. Membership is checked without `n.mu`, again under it.
80. The missed rotation record (task 6.7) holds serial, signer fingerprints, the relaying member's name and time; it lives in memory only and is lost on restart.
81. A stored `manifest.signed` that fails to decode or carries another id is ignored with a warning and the node starts in `pending` (task 6.14); the `.manifest.pending` journal of earlier builds is gone.
82. UPnP validation (task 6.8): goupnp does not expose the SSDP source address, so the gateway check compares the `Location` host and the SOAP control URL host with the default-route gateway. A mapping is published only while a member observation newer than 11 minutes confirms its IP (any transport, any port).
83. A non-empty `tun.name` must also not be `.` or `..` (task 6.10). If the kernel returns another interface name, the firewall is rebuilt for it before the link is configured.
84. Own endpoints are shown with `source` from section 6.5.1 (`advertise`, `upnp`, `observed`, `local`); CGNAT addresses have `scope=lan`; a change of NAT type alone does not log a new block (task 6.17).
85. The link handshake keeps the upstream 6 s deadline (within the 10 s of section 11 item 10). `MaxInboundPerKey` counts inbound links on all listeners, local ones included (task 6.1).
86. Bench finding (2026-12-05): after a link comes up, ext messages to that neighbor are lost for about 9 s while ironwood converges; gossip recovers through the warmup resends and the 50–70 s digest round. Since task 6.5 nodes join `active` with the manifest of their invite, so test/netns/stage3.sh waits up to 90 s for endpoint records instead of 10 s.
87. The 6.12 OpenRC script runs the daemon as `root:yggtail` (`command_user`), like `Group=yggtail` in the systemd unit: without `CAP_CHOWN` the daemon can hand its socket only to its own group.
88. A pending node with a stored manifest dials, accepts links from and answers manifest gossip of member keys only (task 6.3); "stored manifest" means serial ≠ 0. Bootstrap URIs accept exactly `?key=<64 lowercase hex>` (length limit 270); endpoint records still carry no query. linkmgr matches dial attempts without the query, because core reports links without it.
89. Beacon v2 (task 6.4) keeps the key label `yggtail-beacon-v1`; v1 is told apart by the version field and the length. Without any manifest a node dials any beacon key; with a manifest only members.
90. Task 6.9: "private" punch candidates are those `endpoints.Public` rejects (RFC 1918, ULA, 100.64/10); they are used only inside the masked prefixes of our own interfaces.
91. Invite files and CLI (tasks 6.5, 6.16, 6.18, 6.19, 6.22): `net invite --out` replaces an existing file; `--generate-key` never overwrites `keys/<name>.key`; at most 8 bootstrap URIs go into an invite; check failures in 6.22 exit with 1, a bad `--address` is a usage error (2). Without `network.hjson` in `--dir` there is nothing to compare, so the unsigned-edit check is skipped. The `admin.hjson` template lives in `src/yt/config/admin.hjson`.
92. The systemd unit (task 6.12) adds `ProtectHostname`, `RestrictRealtime`, `SystemCallArchitectures=native` and `SystemCallErrorNumber=EPERM`, uses `RuntimeDirectory=yggtail` (mode 0750, preserved) and no `PrivateDevices`/`ProtectClock` (they would block `/dev/net/tun`); `ExecStartPre=-+/sbin/modprobe -q tun`. `systemd-analyze security` rates it 2.8 (OK). OpenRC drops every capability except `cap_net_admin` and `cap_net_bind_service` from the bounding set.
93. DNS (task 6.13): names inside `fd<id>::/32` outside the two reverse zones are answered locally without SOA and never forwarded; the zone apex and empty intermediate names give NODATA with SOA. Upstreams equal to the resolver itself or inside any local yggtail network are skipped with a warning. In `"resolv.conf"` mode a missing original is saved and restored as an empty file; the refusal rules are re-checked on every manifest update and every 30 s. Status reports `dns.system`, `registered` and `resolv_conf`.
94. Manifest push (tasks 6.20–6.21): the admin client presents no certificate (TLS 1.3 key exchange is ephemeral); a declared length over 60 KiB gets verdict 2 unread and is not cached; verdict 1 is not cached; a push without a verdict is retried once per dial round; a node without a stored manifest does not push; the admin output for verdict 2 is a fixed text, since the server returns only the byte. The per-IP limit also applies to admin publishes, so quic and tls URIs of one node from one IP give one verdict and one error line.
95. ~~The OpenRC and BusyBox scripts are "installed from the tarball", but nothing builds a tarball.~~ Resolved (owner's decision, 2026-12-05): an Alpine package. `contrib/apk/generate.sh` runs on Alpine with `abuild` (CI: an `alpine:3` container, x86_64 and aarch64), takes a prebuilt static binary via `YGGTAIL_BIN`, maps git-describe versions to `<base>_git<N>`, depends on `nftables`, creates the `yggtail` group in `pre-install` and installs the binary, `/etc/init.d/yggtail`, the config example, `/etc/yggtail` and `/var/lib/yggtail` (0700). Without `PACKAGER_PRIVKEY` it signs with a throwaway key and writes its `.rsa.pub` next to the `.apk`. `YGGTAIL_APK=<apk> test/init/run.sh openrc` installs the signed package and runs the OpenRC checks on it. BusyBox init: the script is copied from the repository.
