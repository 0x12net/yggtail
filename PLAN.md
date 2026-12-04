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
- Implementation proceeds strictly by the stages of section 12. Within a stage, tasks are done in the order given. The next stage starts only after the acceptance criteria of the previous one are met.
- Every task ends with tests (unit and, where specified, integration tests on the test bench from section 14). A task without tests is not considered done.
- Changes to upstream code (`src/core`, `src/ipv6rwc`, `src/multicast`, `src/address`, `src/tun`) are allowed only from the list in section 11. Everything else is written in new packages.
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
- **systemd-resolved** is not required. Integration with it is a separate explicit setting `dns.systemd_resolved` (section 8). On systems without resolved it is set to `"off"`, and the user routes queries to the resolver (dnsmasq, unbound, `/etc/resolv.conf`).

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
| network id | an even byte `"00"`–`"fe"`, defines the address prefix |
| endpoint record | a record signed with the node key containing its external addresses |
| ext message | a new message on top of ironwood sessions (section 6.1) |
| bootstrap | a hint of a network node's address without a key binding (from an invite, `run --bootstrap`, `connect`); used when the node has no links |
| invite | a `yggtail://join/…` string for connecting a new node |
| link | a transport connection between neighbors (quic, tls, wss/ws) |
| `KeyFilter` | the "key is a manifest member" check for all links |

## 2. Decisions made (summary)

1. **The network is isolated.** Nodes establish links only with manifest members. At least one node with a publicly reachable address (analogous to DERP) is needed, otherwise nodes behind NAT will not find each other.
2. **The manifest** is signed only by root. There may be several root keys; a signature by any trusted key is sufficient. There is no delegation.
3. **The manifest version** is `serial` (uint64, unix time of signing, strictly increasing). There is no separate issue date.
4. **Trust in root keys.** A node obtains root keys only from an invite or from a local manifest file (`join --manifest`). There is no trust on first use (TOFU). A new manifest is verified against the keys the node trusts *now*. After a manifest is accepted, its `root_keys` entirely replace the trusted keys. There are no rotation chains.
5. **There are no node addresses in the manifest.** Nodes announce their addresses themselves via signed endpoint records; the records spread by gossip and are cached on disk.
6. **Network size** is tens of nodes. The manifest is transmitted whole, there are no deltas.
7. **We do not use DHT.**
8. **The network id defines the prefix:** nodes `fd5a:<id>00::/24`, subnets `fd5a:<id+1>00::/24`, route on tun `fd5a:<id>00::/23`. There may be several instances (networks) on one machine.
9. **We do not use `GroupPassword`.** Isolation is provided by `KeyFilter`.
10. **There is no network name.**
11. **Multicast with blind beacons:** a beacon contains neither the node key nor the open port. Multicast links go through `KeyFilter`.
12. **Joining by invite** in two modes: with the node key inside or without it.
13. **Transports:** by default `quic` and `tls` on port `0x5a00 + id`, `ws` optionally behind a reverse proxy with TLS (the listener address is specified explicitly, `wss://` from outside), `tcp` is forbidden. Proxies for outgoing connections are not supported.
14. **The local config** contains only machine settings. State is stored separately.
15. **The format** of the local config and of the manifest source is HJSON. The signed manifest is JSON in an envelope.
16. **Upstream DNS:** the `dns.nameservers` list in the local config: IP addresses and the keywords `network` (servers from the manifest's `network.nameservers`) and `system` (the system DNS). Default is `["network", "system"]`.
17. **ACLs** are allow-only. The `acl` field is mandatory; `net init` creates a manifest with a single "allow-all" rule (`{from: ["*"], to: ["*"], ports: ["*"]}`). Filtering is done by the receiver via nftables.
18. **DNS:** names `<name>.<base_domain>` and `*.<name>.<base_domain>` automatically, plus the node's `domains` (exact, wildcard, regex, any domains). Which system queries reach the resolver is defined by the systemd-resolved integration setting `dns.systemd_resolved` (`domains` by default, `all`, `off`), as in Tailscale (split DNS by default, "Override local DNS" is `all`).
19. **The root key does not leave the admin's machine.** The admin signs the manifest locally, copies `network.signed` to any node of the network and publishes it there (`yggtail net publish`). The `net` commands work without a running node.

## 3. Starting codebase and rules for working with the fork

### 3.1. Repository

- The repository is a fork of yggdrasil-go on GitHub: `git@github.com:0x12net/yggtail.git`. The local working copy is the project root (the plan lies in the root as `PLAN.md`): remote `origin` is the fork, remote `upstream` is `https://github.com/yggdrasil-network/yggdrasil-go.git`, full history (not shallow). The `develop` branch mirrors upstream; development happens in the `yggtail` branch from commit `c26760b` (v0.5.15-7).
- The Go module stays `github.com/yggdrasil-network/yggdrasil-go`, so as not to rewrite imports and to make pulling upstream easier.
- The product is a single `yggtail` binary from `cmd/yggtail/`: daemon and CLI in one. `cmd/yggdrasil`, `cmd/yggdrasilctl`, `cmd/genkeys` are not removed and must build (this is checked in CI), but they are not part of the deliverable.

### 3.2. Rules for changing upstream code

- Every change in an upstream file is marked with a `// yggtail: <reason>` comment.
- Changes are minimal: a hook or an option, while the logic goes into new packages.
- Upstream default behavior (without the new options) is not broken: existing upstream tests pass.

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
| `src/yt/state` | state directory: node key, manifest, cache |
| `src/yt/ext` | ext message codec, routing by subtype |
| `src/yt/gossip` | propagation of the manifest and endpoint records |
| `src/yt/endpoints` | collecting own addresses, endpoint records, address cache |
| `src/yt/linkmgr` | automatic link management |
| `src/yt/natt` | external address, UPnP/NAT-PMP, hole punching |
| `src/yt/beacon` | blind multicast beacons |
| `src/yt/acl` | ACL compilation, nftables generation, conntrack |
| `src/yt/dns` | resolver, forwarder, integration with resolved |
| `src/yt/invite` | invite format |
| `src/yt/config` | local config (HJSON), default values |
| `src/yt/node` | node assembly: lifecycle, wiring of subsystems |
| `src/yt/adminapi` | admin API handlers |
| `cmd/yggtail` | CLI and daemon |

## 4. Architecture and node lifecycle

### 4.1. Components

```
                    ┌──────────────── yggtail run --id 3c ────────────────┐
  config.hjson ───► │ node                                                 │
  /var/lib/...  ◄──►│  ├─ trust/manifest ── KeyFilter ──► core (ironwood)  │◄─ links quic/tls/wss
                    │  ├─ gossip ◄── ext messages ───────► core           │
                    │  ├─ endpoints + natt (UPnP, observed, punch)         │
                    │  ├─ linkmgr ── CallPeer/CloseLinks ──► core          │
                    │  ├─ beacon (multicast)                               │
                    │  ├─ ipv6rwc + tun (yggtail-3c, fd5a:3c00::/23)       │
                    │  ├─ acl ──► nft (table inet yggtail_3c)              │
                    │  ├─ dns ──► resolvectl                               │
                    │  └─ adminapi ◄── unix:///run/yggtail/3c.sock ◄── CLI │
                    └──────────────────────────────────────────────────────┘
```

### 4.2. Node states

| State | Condition | tun | Links | What it does |
| --- | --- | --- | --- | --- |
| `pending` | `trust.json` exists, there is no accepted manifest or the node's own key is not in the manifest | not up | outgoing only, to any keys; incoming forbidden | connects to bootstrap addresses, the cache and neighbors from multicast, requests the manifest |
| `active` | a manifest is accepted, own key is in `nodes` | up | `KeyFilter` per manifest | full functionality |
| `stale-trust` | `active` or `pending`, and the rejected cache holds a manifest with a serial greater than the current one, rejected because of a signature by an unknown key, which was received ≥10 min ago and has not since been superseded by an accepted manifest | as in the underlying state | as in the underlying state | writes a warning to the log and `status`: a root rotation was probably missed, `yggtail trust reset` is needed |

Transitions:
- `pending → active`: a manifest containing the node's own key is accepted.
- `active → pending`: a manifest without the node's own key is accepted (the node is excluded). tun is brought down, the nft table is replaced with the "deny-all" table, DNS is removed from resolved.
- The `stale-trust` state is a flag on top of the main state; it does not change behavior.

### 4.3. Startup order of `yggtail run --id <id>`

1. Read the config (`/etc/yggtail/<id>/config.hjson`; if the file does not exist, use default values) and the state (`/var/lib/yggtail/<id>/`). If `trust.json` or `node.key` is missing, exit with the error "node is not joined, use `yggtail join`". If `trust.id` does not match `--id`, exit with an error.
2. `address.SetPrefix(0xfd, 0x5a, id)` — strictly before core is created.
3. If `firewall = "nftables"`, install the "deny everything except service ICMPv6" table (section 7.7). If this fails, exit with an error (fail closed). tun is brought up only after this step.
4. Create core: node key, `KeyFilter`, `PeerFilter` (section 7.2), listeners (section 7.5), ext handler.
5. Load `manifest.signed`, if it exists, and re-verify it against `trust.json`. If the node's own key is in `nodes`, switch to `active`.
6. Start admin API, gossip, endpoints, natt, linkmgr, beacon.
7. In `active`: bring up tun (the "deny-all" table is already in place), apply the manifest ACL, start DNS and register it in resolved. If applying the manifest ACL fails, the "deny-all" table remains, `status` shows `acl: error`, the next attempt happens on the next manifest or after 60 s.
8. On SIGTERM or SIGINT, strictly in this order:
   1. remove DNS from resolved (`resolvectl revert`);
   2. bring down tun;
   3. delete the nft table;
   4. close links;
   5. save the cache.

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

  The fingerprint is printed in `status`, in `join` (keyless mode) and in `net` commands. Fingerprints are for human verification. Commands that establish trust (`trust reset --root`) accept only full keys; a fingerprint is allowed where it merely selects an already known key (`net root remove`).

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
    # network id: even byte, two hex digits; set in `net init`, never changes
    id: "3c"
    # node names of the form nas.host.server
    base_domain: "host.server"
    # optional: upstream DNS for the whole network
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
        re:^(wiki|docs)\.corp\.local$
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
| `network.id` | string | yes | `^[0-9a-f]{2}$`, value is even |
| `network.base_domain` | string | yes | valid DNS name, 1–10 labels, no trailing dot, lowercase |
| `network.nameservers` | []string | no | 0–4 elements; each is an IP or `IP:port`, or `[IPv6]:port` |
| `network.serial` | uint64 | yes | > 0 |
| `root_keys` | []string | yes | 1–8 unique hex keys |
| `nodes` | []object | yes | 1–250 elements |
| `nodes[].name` | string | yes | `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`, unique |
| `nodes[].key` | string | yes | hex key, unique, does not match any of `root_keys` |
| `nodes[].tags` | []string | no | 0–32, each matching the same regexp as the name |
| `nodes[].domains` | []string | no | 0–64, see below |
| `acl` | []object | yes | 0–250 rules; an empty array is allowed and means "deny-all" (warning at `net sign`) |
| `acl[].from`, `acl[].to` | []string | yes | 1–64 selectors, grammar in section 7.7 |
| `acl[].ports` | []string | yes | 1–64 entries, grammar in section 7.7 |

`domains` entries:
- exact name: a valid DNS name;
- wildcard: `*.` + a valid DNS name;
- regular expression: `re:` + an RE2 expression of at most 256 characters that compiles with `regexp.Compile`.

All names are converted to lowercase.

Overall limits:
- Payload is at most 40 KiB; this is checked at `net sign`. After base64 (×4/3) this is ~54 KiB plus up to 8 signatures (~1.3 KiB), so the envelope fits into a single ext message (60 KiB). In practice this is 150–250 nodes depending on the number of domains and ACL rules. Size is what is considered limiting; the limits on element counts are an upper bound.
- Unknown fields are an error at `net sign` and a warning when received on a node (for compatibility with future versions).

Errors at `net sign`:
- duplicate name or key;
- the same exact name in `domains` of two nodes;
- an exact name in `domains` matches `<name>.<base_domain>` of another node;
- an ACL selector refers to a nonexistent name or tag;
- invalid port entry.

Warnings at `net sign`:
- an ACL rule whose `to` does not match any node;
- overlap of wildcards and regular expressions between different nodes.

#### File `manifest.signed`

The envelope from section 5.2 with the manifest payload. It is stored this way both in the node state and on the admin's side.

### 5.4. Endpoint record

Payload (JSON):

```json
{"v":1,"id":"3c","key":"<hex pub of the node>","seq":1796292000123,"endpoints":["quic://203.0.113.5:23100","tls://203.0.113.5:23100","quic://192.168.1.10:23100"],"nat":"cone","punch":true}
```

| Field | Rules |
| --- | --- |
| `seq` | uint64; the node sets `max(prev_seq + 1, unix_ms)` and saves `prev_seq` in its state |
| `endpoints` | 0–16 URIs up to 200 characters long; schemes `quic`, `tls`, `wss`; host is an IP or DNS name; port is required |
| `nat` | `none` (external address equals local), `cone`, `symmetric` or `unknown` |
| `punch` | bool; `true` if the node accepts hole punching (`nat.hole_punching = true` in the config and hole punching is not disabled). Missing field = `false` |

Forbidden hosts in `endpoints`:
- loopback, unspecified, multicast, link-local (`fe80::/10`, `169.254.0.0/16`);
- `fd5a::/16`, `200::/7`.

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
| `trust.json` | JSON | `{"v":1,"id":"3c","root_keys":["<hex>"]}` |
| `manifest.signed` | envelope | last accepted manifest |
| `peers.cache` | JSON | see below |
| `seq` | text | last `seq` of its own endpoint record |

`peers.cache`:

```json
{"v":1,"records":{"<hex key>":<endpoint record envelope>},"dial":{"quic://203.0.113.5:23100":{"last_ok":1796292000,"fails":0}},"bootstrap":["quic://203.0.113.5:23100"]}
```

- `bootstrap`: hints without a bound key: from the invite, `run --bootstrap`, `connect`. Up to 8 are kept (new ones evict old ones), they survive restarts. Used when the node has no links at all (in `pending` and in `active`, section 7.4). `yggtail connect --forget <URI>` removes a hint.

Write rules:
- All files are written atomically: first to a temporary file, then `fsync` and `rename`.
- The cache is saved no more often than once per 30 s and when the node stops.
- On load, records of nodes that are not in the manifest are discarded.

### 5.6. Invite

- Unencrypted: `yggtail://join/` + base64url without padding of the JSON:

  ```json
  {"v":1,"id":"3c","root_keys":["<hex>"],"bootstrap":["quic://203.0.113.5:23100","tls://vpn.example.com:23100"],"key":"<hex of the 32-byte ed25519 seed>"}
  ```

  The `key` field is present only in "with key" mode. `bootstrap`: 0 to 8 URIs with schemes `quic`, `tls`, `wss`.
- With a passphrase: `yggtail://join-enc/` + base64url without padding of `salt(16) || nonce(24) || ciphertext`:
  - key: `scrypt(passphrase, salt, N=32768, r=8, p=1, len=32)`;
  - cipher: XChaCha20-Poly1305;
  - plaintext: the same JSON;
  - AD: the string `yggtail-invite-v1`.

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
- **`ManifestData` only on request.** The message is processed only if it is a response to its own `ManifestGet` sent to this neighbor no more than 10 s ago. Unsolicited `ManifestData` is dropped without parsing. This way a foreign key in `pending` cannot slip in an envelope (including to raise a false `stale-trust` flag).
- **Receiving `ManifestData`:** verification per the rules of section 7.1.
  - If the manifest is accepted: save it, apply it and immediately send `ManifestHave` to all neighbors.
  - If rejected: log the reason (debug) and add the hash to the rejected cache. If the reason is a signature by an unknown key with a serial greater than the current one, count it toward the `stale-trust` flag (section 4.2).
- **Publishing:** the admin API `publishManifest` verifies and accepts the manifest locally like a regular `ManifestData`, after which it propagates by itself.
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
- Beacon key: `k_i = BLAKE2b-256("yggtail-beacon-v1" || root_key_i || id_byte)` for each trusted root key `i`.
- Packet: `nonce(24) || XChaCha20-Poly1305(k, nonce, plaintext = version(u16 BE = 1) || port(u16 BE), ad = "yggtail-beacon-v1" || id_byte)`. That is 44 bytes, none of which is plaintext data.
- **Sending:** on each allowed interface with a link-local address. Interval and randomization as in upstream (`_announce`). If there are several trusted root keys, one beacon is sent per key.
- **Receiving:** packets from the machine's own addresses (any address of any of its interfaces) are dropped immediately: the beacon contains no key, so one's own beacon cannot be filtered out by key as in upstream ([multicast.go:431](src/multicast/multicast.go#L431)). Other packets are tried for decryption with each `k_i`. If decryption fails, the packet is silently dropped.
  - After successful decryption: if there is no link with this `fe80::…%iface` yet, call `CallPeer("tls://[fe80::x%iface]:port")` without a bound key; `KeyFilter` will do the check.
  - At most one attempt per source address per 10 s.
- **Replaying a beacon** from a foreign address only leads to a handshake with a non-participant, which `KeyFilter` will reject. Replay protection is not needed.
- **Known limitation.** The beacon key is derived from the public root key, which is known to all participants, invite holders and excluded nodes. They can decrypt beacons and see that there is a network participant on the LAN. They still cannot connect (`KeyFilter`), so this is accepted.
- **Duplicate links.** The peer's key is unknown before the handshake, so both nodes may call each other simultaneously, and two links will appear. Ironwood allows several links with the same key, so this is not an error, but the extra link is closed: after the handshake, the node with the **larger** key closes its **outgoing** links to that key if it already has an incoming link with it. The node with the smaller key closes nothing. As a result, the outgoing link of the node with the smaller key remains. linkmgr applies the same rule to any duplicates (section 7.4).
- **Link-local TLS listener** on the interface: as in upstream (`ListenLocal`).
- **Interfaces:** by default, all `up` interfaces with the multicast flag, except `exclude` from the config (section 8). If `include` is set, only interfaces from it are used.

### 6.5. External address (observed address)

- The node sends `ObservedReq` to each neighbor when a link is established and every 5 min.
- The neighbor responds with the addresses from which it sees links from this node: `PeerInfo.RemoteAddr` of all its links with the sender's key (section 11, item 6).
- The node collects responses per transport:
  - for `quic` links: the UDP address of the QUIC socket;
  - for `tls` links: the TCP address. It is used only as an endpoint candidate if the port matches the port of the `tls` listener.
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
     - private IPv4 (RFC 1918, `100.64.0.0/10`) and IPv6 ULA, except `fd5a::/16`. They are needed by nodes behind the same NAT and on the same LAN.
   - Not taken:
     - temporary (privacy) and deprecated IPv6 addresses: they change often;
     - anything cut off by the host filter of section 5.4 (link-local, loopback, `fd5a::/16`, `200::/7`).
   - Within this group, global addresses come before private ones.

**Never included:**
- `ws` listeners: from outside, the node is visible only via `wss://…` from `advertise`;
- link-local addresses: L2 neighbors are found by multicast;
- addresses cut off by the host filter.

**Assembling the record.** Duplicates are removed. The set is rebuilt every 30 s and when interface addresses change. If the set changed, a new record is issued (section 6.3).

### 6.6. Hole punching

**When.** linkmgr wants a direct link with node B (section 7.4), direct connection to all of B's endpoints failed, A has `nat.hole_punching = true`, B's endpoint record has `punch: true`, and `nat` ≠ `symmetric` for at least one of them. If B nevertheless receives a `PunchOffer` while hole punching is disabled (the record is stale), it silently ignores it, and A considers the attempt failed after a 10 s timeout.

**Candidate exchange.**
1. A sends B (via the session, i.e. along the existing path in the network) `PunchOffer{n, c}`. `c` is A's external UDP candidates (observed, UPnP) and its private LAN addresses with the QUIC socket port.
2. B responds with `PunchAnswer{n, c}` and immediately starts hole punching.
3. A starts hole punching when it receives the response.

**Hole punching.**
- For 10 s, each side sends a probe packet every 100 ms from the **shared** QUIC UDP socket to each of the peer's candidates.
- Probe packet: `0x00 || "YTP1" || nonce(8)`. The first byte is `0x00` (QUIC bit `0x40` is cleared), so quic-go hands the packet to `Transport.ReadNonQUICPacket` rather than to the QUIC stack.
- The side with the smaller public key (byte comparison) is the **client**. 200 ms after hole punching starts, the client calls `CallPeer("quic://<candidate>?key=<hex B>")` in parallel for each candidate; the first successful link wins. The other side only sends probe packets; its QUIC listener accepts the connection the usual way.

**Limits.**
- At most one hole punching attempt with a given node at a time, and no more often than one attempt per 2 min per pair (backing off up to 30 min on repeated failures).
- Failure is normal: traffic goes via relaying through the network.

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

**There is no TOFU.** `trust.json` is created only by the `join` command from an invite or from a local manifest file, so a node always has trusted root keys from the very start. A manifest signed by an unknown key is never accepted.

**Root rotation** (a procedure for the admin, documented in the README):
1. Sign with the old key a manifest with `root_keys` = old + new.
2. Wait.
3. Sign with the new key a manifest with `root_keys` = only new.

A node that falls behind ends up in `stale-trust` and is repaired with the `yggtail trust reset` command.

**Multiple admins.** There can be several root keys, but the source of truth is a single `network.hjson` file. There is no synchronization between copies: if two admins each sign their own copy, the manifest with the larger serial is applied, and the changes of the second are lost. The recommendation is to keep the admin's working directory in git. This is a known limitation.

### 7.2. Membership and filters

- **`KeyFilter(key, dir)`** — a callback in core (section 11, item 1), called for all links, including multicast.
  - `active`: allowed if `key ∈ manifest.nodes` and `key ≠ own`.
  - `pending`: outgoing allowed to everyone, incoming forbidden.
- **Closing links.** When the manifest changes, the node closes all links with keys that are no longer allowed (`CloseLinksTo`, section 11, item 5). Before closing, the excluded node receives the new manifest; otherwise it would not learn of its exclusion and would not move to `pending`:
  1. `KeyFilter` immediately stops admitting new links with the excluded key K.
  2. Existing links with K are kept for up to 10 s. The node sends K a `ManifestHave` and answers its `ManifestGet`. This is the only ext message processed from K during this period.
  3. After sending `ManifestData` (or after 10 s if there was no request) — `CloseLinksTo(K)`.
- **`PeerFilter(ip)`** (outgoing connections, upstream mechanism). Forbidden:
  - `fd5a::/16`;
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

- **Prefix:** `address.SetPrefix(0xfd, 0x5a, id)` (signature `SetPrefix(p ...byte)`). `GetPrefix()` returns `[]byte`. It is set once per process, before core is created; a repeated call panics.
- **The global prefix is needed only by core, ipv6rwc and tun.** Code in `src/yt/*` (manifest, ACL, DNS, CLI) computes addresses with pure functions taking an explicit prefix, `address.AddrForKeyWithPrefix(prefix, key)` and `address.SubnetForKeyWithPrefix(prefix, key)`; the prefix is derived from the network id. Therefore unit tests of `src/yt/*` work with any ids in a single process, and the global prefix is not touched in them.
- **`address` tests.** For tests there is a reset `resetPrefixForTest()` in `export_test.go` (visible only to tests of the `address` package). Tests do not depend on run order (`-shuffle on`, `-count=2`).
- **Without a call to `SetPrefix`** upstream behavior does not change (`{0x02}`), so `cmd/yggdrasil` works as before.
- **Node address:** bytes `fd 5a <id> <number of leading ones>` + 96 bits of the key. The id byte and the ones byte are in the same group: `fd5a:<id><ones>:…`. Example: `fd5a:3c00:d274:b793:f728:a1bb:7588:ce63` (id `3c`, ones `00`).
- **Node subnet:** bytes `fd 5a <id|1> <number of leading ones>` + 32 bits of the key + `::/64`. Example: `fd5a:3d00:d274:b793::/64`. 32 bits can be brute-forced in minutes, so the "subnet → key" mapping is done only via the manifest (section 7.2).
- **tun:**
  - name `tun.name` from the config, default `yggtail-<id>`. Everywhere below (`iifname` in nft, `resolvectl`) the **actual** name is substituted; in the text it is denoted `<tun>`;
  - the node address with mask `/23`, i.e. a route to `fd5a:<id>00::/23`;
  - MTU from the config.
- **id conflict.** If the route `fd5a:<id>00::/23` already exists on another interface, `run` exits with an error.
- **Known limitation.** There are only 128 even ids, and an id cannot be changed. A machine cannot belong to two networks with the same id. If this happens, one of the networks has to be recreated with a different id.
- **Default port:** `0x5a00 + id` (for `"3c"` this is `23100`).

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
     3. `tls` (started after 250 ms);
     4. `wss` (after 1 s).
   - An endpoint that succeeded in `peers.cache` is tried first.
   - The first successful connection wins; the rest are cancelled.
   - All attempts are made via `CallPeer` with `?key=<hex K>` in the URI (key pinning).
4. **Retries.**
   - For each endpoint the pause doubles after each failure: 1 s, 2 s, … up to 5 min. Success resets the pause.
   - No more than 8 connection attempts at the same time.
5. **Bootstrap.**
   - URIs from `peers.cache.bootstrap` (from `--bootstrap`, `yggtail connect` and the invite) are tried without key pinning, with the same retry logic.
   - They are used only when the node has no links at all: constantly in `pending`, in `active` — when all links are lost.
   - In stages 1–2 there is no linkmgr yet; this function is performed by the simplified bootstrap dialer from task 1.7.
6. **Duplicates.** If there is more than one link with the same key, the rule from section 6.4 applies: the node with the larger key closes its outgoing links if an incoming one exists.

### 7.5. Transports and listeners

- **The `listen` config** is a list of strings, with the same syntax as `advertise` (section 8). An element is either a full listener URI or a shorthand:

  | Entry | Expands to |
  | --- | --- |
  | `"quic://[::]:443"`, `"tls://0.0.0.0:443"`, `"ws://127.0.0.1:8080"` | exactly this listener |
  | `"<address>"`, e.g. `"192.168.1.10"`, `"::"` | `quic://<address>:<default port>` and `tls://<address>:<default port>` |
  | `"<address>:<port>"`, e.g. `"[::]:443"`, `"0.0.0.0:443"` | `quic://<address>:<port>` and `tls://<address>:<port>` |

  - The default port is `0x5a00 + id`.
  - An empty list (the default) is the same as `["::"]`, i.e. `quic://[::]:<port>` and `tls://[::]:<port>`.
  - Allowed schemes for a full URI are `quic`, `tls`, `ws`.
- **Address `::`** is a dual-stack socket (IPv4 and IPv6). If it could not be opened (`bindv6only=1` or IPv6 disabled), `0.0.0.0` with the same port is opened in addition or instead.
- **WebSocket.** There is no wss listener in upstream ([link_wss.go:80](src/core/link_wss.go#L80)), and we will not build one. The scheme for closed networks is as follows:
  - the node runs a `ws` listener on any address, but **only explicitly**: a full URI in `listen` with address and port (`"ws://127.0.0.1:8080"`, `"ws://192.168.1.10:8080"`). `listen` shorthands and the default value never include `ws`. A URI without an address or with `::`/`0.0.0.0` is a startup error;
  - in front of it sits a reverse proxy (nginx, Caddy, CDN) that terminates TLS and proxies WebSocket;
  - externally the node advertises `wss://vpn.example.com/…` via `advertise`;
  - other nodes connect via the existing upstream wss dialer.

  - **The cost.** Between the reverse proxy and the node the handshake goes in plaintext, so the node key is visible on that segment. On loopback this concerns no one. If the address is not loopback (the proxy is on another machine), the node logs a warning at startup: this segment must be trusted (own LAN, VLAN, WireGuard between the proxy and the node).
- **Forbidden schemes.** `tcp`, `socks` and `sockstls` are rejected everywhere: in the config, in `--bootstrap`, `connect`, invites and endpoint records (a plaintext handshake reveals the node key). `ws` is allowed only as an explicitly specified listener behind a reverse proxy and nowhere else: neither in endpoints nor for outgoing connections.
- **QUIC on a shared UDP socket** (section 11, item 2): one `quic.Transport` per bind address; both `Listen` and all outgoing `Dial`s go through it, as well as probe packets and reading of non-QUIC packets. Outgoing QUIC uses the transport of its own address family.
- **Proxies are not supported.** Neither a config parameter nor environment variables (`ALL_PROXY`, `NO_PROXY`): all outgoing links go directly. The `socks` and `sockstls` schemes are rejected everywhere, like `tcp`. The upstream wss dialer itself calls `http.ProxyFromEnvironment` ([link_wss.go](src/core/link_wss.go)), but this is not changed, not documented and not tested.

### 7.6. NAT: UPnP / NAT-PMP (`src/yt/natt`)

- With `nat.upnp = true`, at startup and every 20 min the node:
  1. looks for an IGD (`goupnp`: WANIPConnection1/2, WANPPPConnection1) with a 3 s timeout;
  2. for each `quic` listener with port P requests a UDP mapping `external = P → internal = <our LAN IP>:P` with a 3600 s lease and description `yggtail-<id>`;
  3. if the port is taken — tries `P + 1 … + 9`, then `AddAnyPortMapping` (IGDv2);
  4. if no IGD is found — tries NAT-PMP on the default gateway.
- A successful mapping yields a candidate `quic://<external IP>:<external port>`.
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
- **Always forbidden:**
  - `ct state invalid`;
  - new TCP connections without SYN (`tcp flags & (syn|ack|fin|rst) != syn ct state new drop`): after a conntrack flush a connection cannot be "picked up" mid-stream, including in the reverse direction;
  - TCP and UDP to the DNS resolver port on the node address (the resolver is only for the local machine, section 7.8). The port is the actual resolver port from `dns.listen` (53 or `auto:<port>`), the destination address is only the node address. With `dns.enabled: false` the rule is not generated, and port 53 on the node can be opened to the network with an ordinary ACL rule (for example, your own DNS server listed in `network.nameservers`).

#### nftables generation

Table `inet yggtail_<id>`. Example for node `nas` of network `"3c"` (tag `server`) and the rules from the examples below. Rules 1, 2, 3, 4, 5 and 10 apply to `nas`; rules 6–9 do not concern it. This example is the golden file for task 2.2.

```
table inet yggtail_3c {
  set r1_src  { type ipv6_addr; flags interval; elements = { fd5a:3c11::1 } }
  set r2_src  { type ipv6_addr; flags interval; elements = { fd5a:3c11::1, fd5a:3c22::1, ... } }
  set r3_src  { type ipv6_addr; flags interval; elements = { fd5a:3c11::1, fd5a:3c22::1, ... } }
  set r4_src  { type ipv6_addr; flags interval; elements = { fd5a:3c22::1 } }
  set r5_src  { type ipv6_addr; flags interval; elements = { fd5a:3c44::1 } }
  set r10_src { type ipv6_addr; flags interval; elements = { fd5a:3d33:4444:5555::/64 } }

  chain input {
    type filter hook input priority filter; policy accept;
    iifname "yggtail-3c" jump in_ygg
  }
  chain forward {
    type filter hook forward priority filter; policy accept;
    iifname "yggtail-3c" jump fwd_ygg
  }
  chain in_ygg {
    ct state established,related accept
    ct state invalid drop
    tcp flags & (syn|ack|fin|rst) != syn ct state new drop
    icmpv6 type { packet-too-big, destination-unreachable, time-exceeded, parameter-problem } accept
    ip6 daddr fd5a:3c00:d274:b793:f728:a1bb:7588:ce63 meta l4proto { tcp, udp } th dport 53 drop
    ip6 saddr @r1_src accept                            # acl[0]
    ip6 saddr @r2_src icmpv6 type echo-request accept   # acl[1]
    ip6 saddr @r3_src tcp dport { 22, 80, 443 } accept  # acl[2]
    ip6 saddr @r4_src tcp dport 445 accept              # acl[3]
    ip6 saddr @r5_src tcp dport 9100 accept             # acl[4]
    ip6 saddr @r10_src tcp dport 22 accept              # acl[9]
    drop
  }
  chain fwd_ygg {
    ct state established,related accept
    ct state invalid drop
    tcp flags & (syn|ack|fin|rst) != syn ct state new drop
    icmpv6 type { packet-too-big, destination-unreachable, time-exceeded, parameter-problem } accept
    drop
  }
}
```

Generation rules:
- Set names are `r<rule index + 1>_src`; each applicable rule has its own set, even if its contents match another's. The comment on each line indicates the source rule (`acl[<index>]`).
- In place of `yggtail-3c` in `iifname`, the actual tun name is substituted.
- The DNS rule (`ip6 daddr <node address> … th dport <port> drop`) uses the actual node address and resolver port; only with `dns.enabled: true`. In the example the node address is `fd5a:3c00:d274:b793:f728:a1bb:7588:ce63`, port 53.
- Empty set — the rule is not generated.
- The "deny-all" table (startup, `pending`): chains without allow rules, only `ct state established,related accept`, service ICMPv6 and `drop`.

#### Application

- The script is fed to `nft -f -` as a single transaction: `add table inet yggtail_3c` + `delete table inet yggtail_3c` + the table definition. This makes the replacement atomic.
- An `nft` error → the node keeps the previous table, logs the error, `status` shows `acl: error`.
- **Revoking already open connections.** After each application of a new table, the node iterates over conntrack entries whose original direction came from the network (source in `fd5a:<id>00::/23`, destination the node address or its subnet). For each entry the same function as `acl check` computes the decision for (source, destination, protocol, destination port). Forbidden entries are deleted (`netlink.ConntrackDeleteFilter`), allowed ones remain. Such a TCP connection will not come back up: the "new TCP only with SYN" rule prevents creating an entry mid-stream.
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
- The answer is `allow (acl[3])` or `deny`. Exit code 0 or 1 respectively.
- The evaluation logic is the same function used during compilation (one implementation).

### 7.8. DNS (`src/yt/dns`)

**Server.**
- UDP and TCP, `miekg/dns`.
- The address is always the node address on tun: `dns.listen: "auto"` = `[<node address>]:53`, `"auto:<port>"` — a different port.
  - **Why not loopback.** resolved sends queries to an interface's DNS server through a socket bound to that interface. A server on `127.x` behind the tun interface is unreachable that way, so the resolver listens on the tun's own address.
  - **Only for its own machine.** The resolver answers only queries from this machine's addresses (the node address and other local addresses) and silently drops the rest. This also works with `firewall: "none"`. The ACL table additionally closes the resolver port to the network.
  - **Port conflict.** If the machine already has a DNS server listening on `[::]:53` (dnsmasq, unbound, Pi-hole), binding will fail. In that case — an error in the log and `status` with a hint to set `dns.listen: "auto:5353"` (resolved supports a DNS server with a port).
- It starts after tun is brought up.

**Name matching.** The name is lowercased and the trailing dot is dropped. Order of checks:
1. `<name>.<base_domain>`;
2. exact names from `domains`;
3. wildcards: from `domains` and the automatic `*.<name>.<base_domain>`. A wildcard matches names that have at least one label before the suffix. The longest suffix wins;
4. regular expressions in the order of nodes and entries in the manifest. The expression is wrapped in `^(?:…)$` and compiled with the `(?i)` flag.

**Answers.**

| Query | Answer |
| --- | --- |
| matched, type AAAA | node address, TTL 60, AA flag |
| matched, other type (A, MX, …) | NOERROR with no records (NODATA), AA |
| not matched, but name inside `base_domain` | NXDOMAIN, AA, not forwarded |
| PTR for a node address or subnet (`ip6.arpa` inside `fd5a:<id>00::/23`) | `<name>.<base_domain>.`, TTL 60 |
| PTR inside `/23`, but not of a node | NXDOMAIN |
| everything else | forwarded upstream |

**Upstream.**
- **The server list** is set in `dns.nameservers` (section 8). Elements:
  - an IP address, `IP:port` or `[IPv6]:port` — that server;
  - `network` — the servers from `network.nameservers` of the current manifest (if the field is not set, the element is empty);
  - `system` — the system servers (see below).

  The list is expanded in order, duplicates are removed. The default is `["network", "system"]`: first the network's DNS, and if they fail, the system one. If the list is empty after expansion, there is no forwarding, the answer is SERVFAIL, and `status` reports this. An unknown keyword is a startup error.
- **System servers** are taken from `/run/systemd/resolve/resolv.conf` (if the file does not exist — from `/etc/resolv.conf`), excluding:
  - the addresses of own tuns (all yggtail instances, `fd5a::/16`);
  - `127.0.0.53` and `127.0.0.54`.

  They are re-read every 30 s.
- Forwarding:
  - the query is sent over UDP; on the TC flag it is retried over TCP;
  - timeout of 2 s per server, servers are tried in turn;
  - EDNS0 is forwarded as is;
  - if all servers fail — SERVFAIL.
- There is no cache: systemd-resolved does the caching.

**Integration with systemd-resolved** (via `resolvectl`). The mode is set by `dns.systemd_resolved` (section 8): `"all"`, `"domains"` or `"off"`. The resolver itself does not depend on the mode: it answers any query that arrives; the mode only determines which queries resolved will direct to it.

**How resolved chooses where to send a query** (the scheme is built on this; it is verified by the first task of stage 2, 2.0):
- the routing domains of all interfaces are compared with the name, and the query goes **only** to the interfaces with the longest match;
- `~.` is also a routing domain: it matches any name (match length 0) and beats interfaces that have only `default-route`. The interface with `~.` receives **all** queries that did not match longer domains, and interfaces with only `default-route` do not receive them;
- if there are no matches at all (nobody has `~.`), the query goes **in parallel** to all interfaces with `default-route yes`, and the first positive answer is used.

Tailscale's modes work the same way: by default it registers only its own domains (our `domains`), and with "Override local DNS" it sets `~.` and takes over all of the machine's DNS (our `all`).

**Registration** (`<tun>` is the actual interface name; with `dns.systemd_resolved: "off"` it is not performed at all):
- `resolvectl dns <tun> <resolver address>`.
- `resolvectl domain <tun> <list>`. Specific routing domains are in the list in both `all` and `domains` modes:
  - `~<base_domain>`;
  - `~<name>` for each exact name from `domains` of all nodes;
  - `~<suffix>` for each wildcard (`*.media.home` → `~media.home`);
  - `~<suffix>` for each regular expression that has a suffix (see below).

  In `all` mode, `~.` is added to the list.
- `resolvectl default-route <tun> yes` in `all` mode, `no` in `domains` mode.
- On each new manifest the list is recomputed and registered again.

**Regex suffix.** For regular expressions to work in `domains` mode (and in dnsmasq/unbound), a fixed suffix is derived from the expression — a domain inside which lie all names it can match. One implementation in `src/yt/manifest`, used by `net sign`, the node and the dnsmasq/unbound recipes:
1. The expression is parsed with `regexp/syntax.Parse` and simplified (`Simplify`); trailing `$`/`\z` anchors are dropped.
2. The trailing sequence of literals is taken (the last literal nodes of the top-level concatenation).
3. If the whole expression is a literal, the suffix equals it. Otherwise the suffix is the part of the literal after the first dot (literal `\.corp\.local` → `corp.local`; `foo\.bar` → `bar`, because `foo` may be the end of a label). A literal without a dot — no suffix.
4. The suffix must be a valid DNS name.

Examples: `re:^(wiki|docs)\.corp\.local$` → `corp.local`; `re:^[a-z]+\.lab$` → `lab`; `re:^foo\..*$` → no suffix.

Rules for `net sign`:
- an expression without a suffix — a warning: works only in `all` mode;
- the suffix is an entire public TLD (`com`, `ru`, … per a built-in list) — the suffix is not registered (otherwise the node would take over the whole TLD), the expression works only in `all` mode, a warning;
- the suffix is inside a public domain (`example.com`) — it is registered, with a warning: all of the machine's names in that domain will be resolved through the node and its upstream.

A name inside the suffix that did not match any expression is forwarded upstream (rather than NXDOMAIN), if it is not inside `base_domain`.

**What follows from this:**
- names from `base_domain`, exact names, wildcards and regular expressions with a suffix go only to our resolver in both modes, so the result is deterministic, including for real domains (`google.com` in `domains`);
- regular expressions without a suffix (or with a suffix that is a public TLD) work only in `all` mode, where all of the machine's DNS goes through the resolver; in `domains` mode `status` lists such expressions as non-working;
- **`domains` mode (the default) does not make the machine's DNS dependent on yggtail:** only the network's names go through the resolver;
- **`all` mode makes all of the machine's DNS dependent on the node.** If the process crashes, the kernel removes tun together with the process, resolved forgets its settings, and the machine's DNS returns to normal. If the process hangs while tun remains, **all** names stop resolving. This is the cost of `all` mode; it is described in the documentation and in a comment in the template.
- When DNS stops and on transition to `pending` — `resolvectl revert <tun>`.
- `dns.systemd_resolved` is not `"off"`, but `resolvectl` is missing or resolved is not running — a warning in the log and `status` with a hint to set `dns.systemd_resolved: "off"`; the server works, the user does the setup (as in `off` mode).
- **`off` mode.** yggtail does not touch resolved. The resolver starts and listens on its address, and the user decides which queries to direct to it and from where (dnsmasq, unbound, `/etc/resolv.conf`). `status` shows the resolver address.
  - If `/etc/resolv.conf` points only to our resolver, the `system` keyword gives an empty list after excluding own addresses. In this case upstream must be set explicitly in `dns.nameservers` (IP or `network`), otherwise the answer is SERVFAIL; `status` reports this. glibc does not understand a port in `resolv.conf`, so this option works only with port 53.
  - For dnsmasq and unbound the documentation gives a split DNS recipe (`server=/<domain>/<resolver address>`) for the same domains that are registered in resolved in `domains` mode.
- With multiple instances, only one may be in `all` mode. If another tun already has `~.` (visible via `resolvectl domain`), the node prints a warning. The behavior of resolved with `~.` on two interfaces is checked on the test bench in task 2.0.

### 7.9. Multiple instances on one machine

Resources of each instance:
- `/etc/yggtail/<id>/`, `/var/lib/yggtail/<id>/`;
- `/run/yggtail/<id>.sock`;
- tun (default `yggtail-<id>`);
- port `0x5a00 + id`;
- table `inet yggtail_<id>`;
- UPnP description `yggtail-<id>`.

Multicast port 9001 is shared (`SO_REUSEADDR`); foreign beacons are discarded during decryption.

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
  # Each element is a full URI (quic | tls | ws) or a shorthand:
  #   "<address>"         → quic and tls on this address, default port
  #   "<address>:<port>"  → quic and tls on this address and port
  # The default port is 0x5a00 + network id (23100 for "3c").
  # Empty = ["::"] = all IPv4 and IPv6 addresses, default port.
  # ws only as a full URI with a specific address (not :: and not 0.0.0.0),
  # behind a reverse proxy with TLS; announced externally via advertise as wss://…
  # Examples:
  #   ["192.168.1.10"]                    LAN only
  #   ["[::]:443"]                        quic and tls on 443
  #   ["quic://[::]:23100"]               QUIC only, no tls
  #   ["::", "ws://127.0.0.1:8080"]       default + ws for nginx on this machine
  listen: []

  # ─── Advertised addresses ─────────────────────────────────────────────
  # Additional addresses the node announces to other nodes. The node finds its
  # own external addresses by itself (via neighbors and UPnP); this field is
  # needed when automatic discovery fails: port forwarding, DDNS, wss behind a proxy.
  # Each element is a full URI (quic | tls | wss) or a shorthand "<host>" / "<host>:<port>"
  # (expands to quic and tls; without a port, the listener's port is used).
  # Examples:
  #   ["vpn.example.com"]                 DDNS name, ports same as the listeners
  #   ["tls://203.0.113.5:443"]           router forwards 443 → 23100
  #   ["wss://vpn.example.com/yggtail"]   node behind nginx/Caddy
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
    # Interface name. Empty = yggtail-<id>, e.g. yggtail-3c.
    name: ""
    # MTU. 65535 is the upstream value for Linux; minimum 1280.
    mtu: 65535
  }

  # ─── DNS ──────────────────────────────────────────────────────────────
  dns: {
    # Answer queries for network names (nas.host.server, domains from the manifest).
    enabled: true
    # Where the resolver listens: "auto" = [<node address>]:53.
    # "auto:5353" uses another port if 53 is taken (dnsmasq, Pi-hole, unbound).
    listen: "auto"
    # Integration with systemd-resolved (only for systems with systemd-resolved).
    # Sets which of the machine's queries resolved sends to the resolver:
    #   "domains" — only network names (base_domain, exact names, wildcard,
    #               regex suffixes); the rest of the machine's DNS does not depend on the node
    #   "all"     — all of the machine's DNS goes through the node's resolver ("~."); needed for
    #               regexes without a suffix; if the process hangs, nothing resolves
    #   "off"     — leave resolved alone; on systems without systemd-resolved
    #               (OpenRC, BusyBox) this is the only option, DNS is pointed
    #               to the resolver manually (dnsmasq, unbound, /etc/resolv.conf)
    systemd_resolved: "domains"
    # Where to forward queries not covered by the manifest; tried in order.
    # Each element is an IP ("192.168.1.1", "[2001:db8::1]:53") or a keyword:
    #   "network" — servers from network.nameservers in the manifest
    #   "system"  — the system DNS
    # Examples:
    #   ["system"]                   system DNS only
    #   ["192.168.1.1", "system"]    your own DNS (Pi-hole, office), system DNS on failure
    nameservers: ["network", "system"]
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
| `yggtail run --id <id> [--bootstrap URI]…` | daemon (section 4.3). `--bootstrap` adds one-time hints |
| `yggtail join <invite> [--key F] [--passphrase-file F] [--no-start]` | section 9.3 |
| `yggtail join --manifest network.signed [--key F] [--no-start]` | join from a local manifest file, without the network; this is how the first node of a network is created (section 9.3) |
| `yggtail keygen [--out F]` | generate a node key, print the pubkey and fingerprint |
| `yggtail config default` | print the commented config template (section 8) |
| `yggtail config check [--id] [--file F]` | check the instance config (or a file) and print the effective values with defaults filled in |
| `yggtail status [--id <id>]` | state, serial, root key fingerprints, own address and name, links, NAT, ACL, DNS |
| `yggtail peers [--id]` | links: key, name, URI, transport, latency, bytes |
| `yggtail nodes [--id]` | manifest nodes: name, address, tags, whether a record exists, whether online |
| `yggtail connect <URI> [--id]` / `yggtail connect --forget <URI>` | add or remove a bootstrap hint of a running node (admin API `connect`) |
| `yggtail acl show [--id]` | print the generated nft table |
| `yggtail acl check <from> <to> <port> [--id]` | section 7.7 |
| `yggtail trust reset (--root <hex>… \| --manifest network.signed) [--id]` | with the node stopped: replace `root_keys` in `trust.json` with full keys (a fingerprint is not enough) or with the keys and manifest from the file; without `--manifest`, delete `manifest.signed` |

`--id` can be omitted if there is exactly one instance on the machine (one directory in `/var/lib/yggtail/`).

### 9.2. Network administration

All `net` commands except `publish` work offline on the admin machine: it does not need to be a network node, and the root key never leaves it. Admin working directory (`--dir`, current directory by default):
- `network.hjson` — manifest source;
- `network.signed` — signed manifest;
- `root.key` — root key (`--root-key` lets you specify another path);
- `admin.hjson` — optional admin settings, not part of the manifest: `{ bootstrap: ["quic://203.0.113.5:23100"] }` — default bootstrap addresses for invites.

Typical network change cycle:

```
# on the admin machine
yggtail net add-node --name phone --tags guest --generate-key    # edit + sign + invite
scp network.signed server:/tmp/
# on any network node
yggtail net publish /tmp/network.signed --wait
```

Changes to `network.hjson` are made via `hjson.Node`, comments are preserved.

| Command | Action |
| --- | --- |
| `yggtail net init [--id HH] --base-domain D` | create `root.key` (if it does not exist) and `network.hjson` with this key in `root_keys`, empty `nodes` and an "allow-all" ACL rule. Without `--id`, a random even byte is chosen |
| `yggtail net sign [--root-key F]…` | validation (section 5.3), `serial = max(prev + 1, now)` (prev is taken from `network.signed` if it exists), write `serial` to `network.hjson`, sign with all specified keys (`root.key` by default), write `network.signed` |
| `yggtail net verify [file]` | check the envelope and schema, print the serial and fingerprints of the signing keys |
| `yggtail net publish [file] [--id] [--wait]` | **on a network node:** send the envelope (`./network.signed` by default) to the running node via admin API `publishManifest`. With `--wait`, wait for propagation (section 9.4) |
| `yggtail net add-node --name N [--tags a,b] (--key HEX \| --generate-key) [--bootstrap URI]… [--passphrase-file F]` | add a node and sign (`net sign`). With `--generate-key`, immediately print an invite with a key (section 9.4) |
| `yggtail net remove-node --name N` | remove a node and sign |
| `yggtail net invite [--bootstrap URI]…` | print an invite without a key |
| `yggtail net root add <hex>` / `yggtail net root remove <hex\|FP>` | change `root_keys` in the source (without signing) |

### 9.3. `join` scenarios

In all variants, `--key F` supplies a pre-created node key (`yggtail keygen --out F`) instead of generating one. This lets the admin add keys to the manifest before the nodes run `join`. With an invite "with a key", `--key` is forbidden.

**From a local manifest** (`yggtail join --manifest network.signed`). Creates the first node of a network; no network is needed for this:
1. Read the envelope. The root keys it is signed with are taken from its own `root_keys`: the file was received from the admin locally and is considered trusted, like an invite.
2. Check the signature and schema. Own key (from `--key` or generated) must be in `nodes`; otherwise an error that prints the pubkey to be added to the manifest.
3. Create directories, `trust.json`, `node.key`, `manifest.signed`; the config from the template if it does not exist (section 8).
4. Unless `--no-start` is given, enable autostart and start the node (see "Starting the service" below). The node starts directly in `active`.

**With an invite** (`yggtail join <invite>`):
1. Parse the invite (for `join-enc`, ask for the passphrase or take it from `--passphrase-file`).
2. If the directory `/var/lib/yggtail/<id>/` already exists, error.
3. Create directories, `trust.json` (id and root_keys from the invite), `node.key` (from the invite, from `--key`, or generated). Write the bootstrap URIs to `peers.cache.bootstrap`. The config is created from the template if it does not exist (section 8).
4. Keyless mode: print the pubkey and fingerprint with the text "send this to the admin".
5. Unless `--no-start` is given, enable autostart and start the node (see "Starting the service" below). The node starts in `pending` and moves to `active` when its key appears in the manifest.

**Starting the service.** `join` detects the init system:
- **systemd** (`/run/systemd/system` exists): `systemctl enable --now yggtail@<id>`.
- **OpenRC** (`/run/openrc` exists): create the link `/etc/init.d/yggtail.<id>` → `/etc/init.d/yggtail` (if it does not exist), then `rc-update add yggtail.<id> default` and `rc-service yggtail.<id> start`.
- **Otherwise** (BusyBox init and others): start nothing, print how to start the node: `/etc/init.d/S42yggtail start` (if the script is installed) or `yggtail run --id <id>`.

If systemd-resolved is not found, `join` sets `dns.systemd_resolved: "off"` in the config it creates from the template and prints a hint about configuring DNS manually. An existing config is not changed.

There is no join without an invite (by a single bootstrap address, TOFU): it is replaced by the invite without a key (`net invite`), which contains the root keys, id and bootstrap addresses. With `--key`, the node uses a pre-created key.

### 9.4. Invites and publishing

**An invite** (`net add-node --generate-key`, `net invite`) is printed immediately, offline:
- `id` and `root_keys` — from `network.hjson`;
- `bootstrap` — from `--bootstrap`, otherwise from `admin.hjson`. If there are no addresses anywhere, a warning: an invite without bootstrap works only via multicast in the LAN;
- with `--passphrase-file` — the `join-enc` format;
- with `--generate-key`, the warning "the string contains a private key" and a reminder to publish `network.signed` are printed to stderr.

The invite can be handed out before publishing: the node will be in `pending` and will join the network as soon as the manifest with its key reaches the bootstrap node.

**`net publish --wait`** (on a node), after `publishManifest`, polls admin API `getManifestPropagation` every 2 s. This is the list of neighbors with their latest serial from `ManifestHave`. The command waits until at least one neighbor with a public endpoint has serial ≥ the new one, but no longer than 60 s; on timeout it prints a warning.

## 10. Admin API

Upstream protocol: JSON `{"request":"<name>","arguments":{…}}` over a unix socket (`src/admin`). Handlers are registered via `AdminSocket.AddHandler`.

**Access permissions.** Directory `/run/yggtail` — `0750`, socket — `0660`, owner `root`, group `yggtail` (created by the package). Only root and members of the `yggtail` group have access to the API: through the API one can publish manifests and inject addresses to connect to (`connect`). A TCP address for the admin API is not supported.

| Request | Arguments | Response |
| --- | --- | --- |
| `getStatus` | — | `{state, stale_trust, id, serial, root_fps[], self{key,fp,name,address,subnet}, nat, acl, dns, links_count}` |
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
2. **QUIC on a shared UDP socket** (`src/core/link_quic.go`).
   - `linkQUIC` holds a `quic.Transport` per listen address.
   - `listen` uses `Transport.Listen`.
   - `dial` uses `Transport.Dial` of the transport of the matching family (without a transport — as now, `quic.DialAddr`).
   - New methods `Core.QUICTransports()` — for natt access to `WriteTo` and `ReadNonQUICPacket`.
3. **Ext messages** (`src/core/types.go`, `src/core/proto.go`, `src/core/api.go`).
   - `typeProtoExt = 0x80`.
   - `Core.SetExtHandler(func(from ed25519.PublicKey, subtype byte, body []byte))` and `Core.SendExt(to ed25519.PublicKey, subtype byte, body []byte) error`.
   - The handler is called outside the core actor (in a separate goroutine or via a channel) so as not to block routing.
4. **ipv6rwc** (`src/ipv6rwc/ipv6rwc.go`).
   - `SetKeyResolver(func(addr address.Address) (ed25519.PublicKey, bool))` and `SetSubnetResolver(func(s address.Subnet) (ed25519.PublicKey, bool))`. If the resolver returned a key, the packet is sent directly to that key without `sendKeyLookup`. If the address is within the network prefix but the resolver did not find a key, the packet is dropped.
   - `SetSourceFilter(func(key ed25519.PublicKey) bool)`: incoming packets from keys that do not pass the filter are dropped (`readPC`, next to [ipv6rwc.go:274](src/ipv6rwc/ipv6rwc.go#L274)).
5. **Closing links by key** (`src/core/api.go`, `src/core/link.go`): `Core.CloseLinksTo(key ed25519.PublicKey)` closes all links with this key (of any type).
6. **Peer address** (`src/core/api.go`): `PeerInfo.RemoteAddr string` — `conn.RemoteAddr().String()` of the link.
7. **Prefix** (`src/address/address.go`).
   - `SetPrefix(p ...byte)` with a panic on a repeated call; the call from yggtail is `SetPrefix(0xfd, 0x5a, id)`.
   - `GetPrefix() []byte`.
   - Default is `{0x02}`.
   - Fix all places where the `[1]byte` type was used (`src/tun/tun.go:120` and others found by the compiler). The tun mask is already computed as `8*len(prefix)-1` ([tun.go:123](src/tun/tun.go#L123)); with a 3-byte prefix this is `/23`.
   - Pure functions `AddrForKeyWithPrefix(prefix []byte, key)` and `SubnetForKeyWithPrefix(prefix []byte, key)`; `AddrForKey` and `SubnetForKey` call them with the global prefix.
   - `resetPrefixForTest()` in `export_test.go`.
   - `address` tests cover both prefixes and are robust to `-shuffle on` and `-count=2`.
8. **Multicast** (`src/multicast/`).
   - An option that replaces beacon construction and verification with external functions: `BeaconCodec{Encode(port uint16) [][]byte; Decode(pkt []byte) (port uint16, ok bool)}`.
   - A group option (`GroupAddress`).
   - Without the options, upstream behavior is unchanged.
   - With a codec set, `CallPeer` is called without `key` and `password` in the URI.
9. **`PeerFilter`** — an upstream mechanism; only its value in `cmd/yggtail` changes (section 7.2).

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
| 1.3 | `src/yt/trust`: acceptance rules of 7.1, `stale-trust`, rejected cache, atomic write | unit: serial rollback, foreign id, signature by an unknown key, rotation A→B, missed rotation, repeated request for a rejected one |
| 1.4 | Core item 7 (prefix) | unit `address`; `cmd/yggdrasil` works as before |
| 1.5 | Core item 1 (`KeyFilter`), item 5 (`CloseLinksTo`), item 6 (`RemoteAddr`) | unit in `core`: rejection of a foreign key on inbound, outbound and local |
| 1.6 | Core item 3 (ext messages) + `src/yt/ext` | unit: exchange between two cores in one process |
| 1.7 | `src/yt/node`: lifecycle 4.2–4.3, listeners 7.5 (without the shared UDP socket), `PeerFilter`, simplified bootstrap dialer (while there are no links — `CallPeer` over `peers.cache.bootstrap` with pauses 1 s → 60 s; replaced by linkmgr in task 3.3) | integration: `run` starts and stops cleanly; a node without links connects to bootstrap |
| 1.8 | Core item 4 (ipv6rwc) + hooking up to the manifest | integration: a packet from a key not in the manifest does not reach tun |
| 1.9 | Manifest gossip 6.2, admin API `publishManifest`, `getManifest`, `getStatus` | test bench: publishing on one node → all 4 nodes get the new serial within ≤ 90 s |
| 1.10 | CLI: `keygen`, `net init/sign/verify/publish/add-node --key/remove-node`, `run --bootstrap`, `connect`, `status`, `peers`, `nodes`, `trust reset`, `net root add/remove`, `join --manifest`, invite without a key (`src/yt/invite` without `join-enc`, `net invite --bootstrap`, `join <invite> --key`) | test bench: acceptance scenario below |
| 1.11 | Init scripts modeled on upstream ([contrib](contrib)): `contrib/systemd/yggtail@.service` (`ExecStart=/usr/bin/yggtail run --id %i`, `CAP_NET_ADMIN`, `CAP_NET_BIND_SERVICE`, `modprobe tun` in `ExecStartPre`); `contrib/openrc/yggtail` — multi-instance, the id is taken from the `RC_SVCNAME` suffix (`yggtail.3c`), `start-stop-daemon` with pidfile `/run/yggtail/<id>.pid`; `contrib/busybox-init/S42yggtail` — starts and stops all instances for which `/var/lib/yggtail/<id>/trust.json` exists. Stopping is via SIGTERM (section 4.3). Init system detection in `join` (section 9.3). The OpenRC and BusyBox scripts are installed from the tarball and are not included in the deb | manual check on the test bench: systemd, OpenRC (Alpine container), BusyBox |

**Stage 1 acceptance** (test bench, 4 nodes: `pub1` with a public IP, `a1`, `a2`, `b1` behind NAT; the admin machine is the test bench host outside the namespaces, not a node):
- On each node `yggtail keygen --out node.key`; the pubkeys are passed to the admin.
- At the admin: `net init --base-domain test.lab`, `net add-node --key …` for all 4 keys. `network.signed` is copied to `pub1`.
- On `pub1`: `yggtail join --manifest network.signed --key node.key` and starting the service.
- At the admin: `net invite --bootstrap <URI pub1>`.
- On `a1`, `a2`, `b1`: `yggtail join <invite> --key node.key`.
- Further changes: `net remove-node`/`add-node` at the admin, copying to any node, `net publish` there.
- Test bench configs: `firewall: "none"` (ACL arrives in stage 2).
- All nodes are `active` and ping each other at `fd5a:<id>…` addresses (in stage 1, via `pub1`).
- A node with a key not in the manifest does not establish a link with any node.
- After `net remove-node` at the admin and `net publish` on any node, the removed node loses all links and moves to `pending` within ≤ 90 s.
- A manifest with a lower serial is rejected.
- Root rotation following the procedure in 7.1 completes without loss of connectivity.

**Local verification (2026-12-03):** Stage 1 passed with four nodes under both NAT configurations, including eviction, readmission, serial rollback and live root rotation. Two instances passed start, restart and stop checks under systemd, OpenRC and BusyBox.

### Stage 2. DNS and ACL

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
| 3.6 | Invites (addition to 1.10): `admin.hjson`, `net add-node --generate-key`, `join-enc`, `net publish --wait`, `join <invite>` in "with key" mode | unit: formats; test bench: both modes |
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

- The yggtail daemon sets a one-second QUIC keepalive interval and a four-second idle timeout. This covers standby links between relays where no application payload triggers the mesh peer monitor. The underlying QUIC implementation enforces a minimum idle deadline of three probe timeouts.
- With shared UDP sockets, inbound and outbound connections can have the same remote URI. Track inbound connections by receiving listener and remote URI. Removing a configured dial or rejecting a duplicate must leave other live connections registered.
- Local verification (2026-12-04): with the same four identities, the same failed relay carrying both directions and the link ownership fix in both builds, the standby dropped the unreachable peer at 6.509 s with the original idle settings and 4.138 s with the new settings. Fresh A→B datagrams arrived at 8.066 s and 5.993 s. SSH replied at 13.688 s and 6.774 s; the control TCP retransmission at 6.839 s preceded path recovery. These are observations for that topology, not a failover guarantee.
- The release binary stayed on its direct path during an 80 s impaired run (127 netem drops, 465 verified 64 KiB frames, 91 SSH replies). With impairment still active, a separate run cut the direct link and the active relay in succession; the same two sessions delivered 10,878,976 verified bytes and 36 SSH replies without reconnecting. The longest SSH gap on relay removal in that run was 6.848 s.
- Resolved locally (2026-12-04): the pinned Ironwood peer actor now publishes RTT atomically for `network.Debug.GetPeers`. The two-node public API test reproduced the race on the original dependency. The connection-churn and ownership tests each passed 50 times under the race detector with the fix. The four-node SSH and bulk TCP failover regression passed without reconnecting. The module replacement and patch provenance are in `third_party/ironwood/PATCHES.md`.

- Operational follow-up: run a separate 12–24 hour local soak with repeated path changes, resource sampling and recovery-time measurement. Short protocol regression runs cover different acceptance criteria.

### Stage 5 (not planned)

Userspace mode (netstack, modeled on yggstack) with ACL inside ipv6rwc; exit node — a SOCKS5 proxy on a node with the `exit` tag. Not implemented without a separate owner's decision.

## 13. Security invariants

1. A node never establishes a link with, accepts packets from, or processes ext messages (except `0x01–0x03` in `pending` and `ManifestGet` from a just-removed node for 10 s, section 7.2) from a key that is not in the accepted manifest.
2. A manifest is accepted only if signed by a key the node trusts at the time of acceptance, with a matching id and a higher serial.
3. Private keys (node, root, from invites) never end up in logs, the admin API or `--json` output. Key files have permissions `0600`, state directories `0700`. Reading a key with permissions wider than `0600` produces a warning.
4. Secrets (MAC, AEAD) are compared only in constant time (provided by the libraries; there are no manual `bytes.Equal` comparisons of secrets).
5. All input data from the network is size-limited (sections 5 and 6) before JSON parsing.
6. tun is never up without an nft table (with `firewall: "nftables"`): at startup the "deny-all" table is installed first, and if installing it fails the node does not start; if applying the manifest ACL fails, the "deny-all" table remains; on shutdown tun is brought down before the table is removed.
7. No outgoing link is ever established to addresses forbidden by `PeerFilter` and the endpoints filter.
8. There are no plugins and no code execution from the manifest. Regular expressions are RE2 only.
9. Timeouts on everything network-related: handshake 10 s, ext request 10 s, DNS upstream 2 s.

## 14. Test bench (`test/netns/`)

- Bash scripts using `ip netns`, `ip link` (veth), `nft`. Running requires root. CI uses `sudo` on `ubuntu-latest`.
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
- **systemd-resolved** for tasks 2.0 and 2.6: a separate container (systemd-nspawn or docker with systemd).
- The stage scenarios from section 12 are written as separate tests and run in CI on every push to the fork.

## 15. Assumptions made during detailing

Decisions that were not discussed separately but were made while preparing the specification. They can be revisited before the corresponding stage starts.

1. A single binary `yggtail` (daemon and CLI). The upstream Go module is not renamed.
2. TOFU and `join --bootstrap` are removed (owner's decision): nodes join only via an invite (with or without a key) or via a local manifest file (`join --manifest`, this is how the first node is created). The daemon always starts with a ready `trust.json`.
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
13. The local Debian test bench (systemd-resolved 252.39, task 2.0) confirmed that a link with `~.` receives unmatched queries exclusively over a default-route-only link. Resolvers on the local tun address answered on port 53 and via `[addr]:5353`. With `~.` on two links, both received the same query; the first successful answer was returned. The same bench verified the running DNS server in `domains`, `all` and `off` modes (task 2.6), routing updates after manifest changes, and cleanup after shutdown. Run `test/resolved/run.sh` to repeat the probes.
14. WebSocket: a wss listener is not implemented; a `ws` listener is allowed on any address, but only as an explicitly specified full URI (owner's decision), behind a reverse proxy; externally `wss://` is announced via `advertise`. For a non-loopback address, a warning at startup.
15. Duplicate links (including from blind beacons) are closed by the node with the larger key: it closes its own outgoing links when an incoming one exists.
16. Bootstrap hints are stored in `peers.cache.bootstrap` (up to 8), survive restarts and are used only when there are no links.
17. The admin API is accessible only to root and the `yggtail` group.
18. Known limitations: there is no synchronization between multiple admins; two networks with the same id cannot coexist on one machine.
19. DNS: specific routing domains (`base_domain`, exact names, wildcard and regex suffixes) are always registered in resolved, `~.` additionally in `dns.systemd_resolved: "all"` mode; `"off"` mode leaves resolved alone. `~.` takes all of the machine's unmatched queries (like Tailscale's "Override local DNS"); there is no parallel sending.
20. Unencrypted TCP is not used at all (owner's decision): neither as a listener, nor in endpoints, nor for outgoing connections.
21. Proxies for outgoing connections are not supported (owner's decision): neither a config parameter nor `ALL_PROXY`/`NO_PROXY`; the `socks`/`sockstls` schemes are forbidden.
22. Upstream DNS is set by the `dns.nameservers` list (formerly `dns.upstream`, owner's decision) with the keywords `network` and `system`; servers are tried in order, default `["network", "system"]`.
23. The manifest field `network.dns` is renamed to `network.nameservers` (owner's decision), for consistency with `dns.nameservers` in the local config.
24. `dns.catch_all` is replaced by `dns.systemd_resolved: "all" | "domains" | "off"` (owner's decision; the field name makes it explicit that this is a systemd-resolved setting): the setting applies only to registration in systemd-resolved; `"off"` means leave the system DNS alone.
25. The ACL gets the `subnet:*` selector — subnets of all nodes; "allow all" = `to: ["*", "subnet:*"]`. The rule from `net init` opens only nodes, not subnets.
26. Until a subsystem is implemented, its config fields have no effect; in stage 1 only `firewall: "none"` is allowed (section 12).
27. The commented local config template is part of the product (owner's decision): `src/yt/config/default.hjson` via `go:embed`; `join` creates the config from it, `config default` prints it; a test keeps the template in sync with `config.Default()`.
28. Endpoint records are forwarded immediately upon receiving a new record (to all neighbors except the source), like the manifest; the periodic `EndpointDigest` is a safety net.
29. A node removed from the manifest receives the new manifest before its links are closed: links with it are kept for up to 10 s until it requests and receives `ManifestData` (owner's decision, section 7.2).
30. `ManifestData` is processed only as a response to the node's own `ManifestGet`; unsolicited envelopes are dropped (owner's decision, section 6.2).
31. Own beacons are dropped by source address (the machine's interface addresses), since the beacon contains no key (section 6.4).
32. Only core, ipv6rwc and tun use the global address prefix; `src/yt/*` code computes addresses with pure functions taking an explicit prefix. For `address` tests — `resetPrefixForTest()` (section 7.3).
33. The ACL rule that closes the DNS resolver to the network uses the actual node address and resolver port and is generated only with `dns.enabled: true` (section 7.7).
34. A node's readiness for hole punching is announced by the `punch` field in the endpoint record (owner's decision, section 5.4).
35. Decryption of beacons by members and removed nodes (they know the root public key) is an accepted limitation (owner's decision, section 6.4).
36. The upstream init systems are supported: systemd, OpenRC, BusyBox init (owner's decision). `join` detects the system and starts the node through it; on an unknown one, it prints the start command.
37. systemd-resolved is not required; integration with it is the explicit field `dns.systemd_resolved` (owner's decision). `join` sets `"off"` in the new config if resolved is not found.
38. Default is `dns.systemd_resolved: "domains"` (owner's decision, like Tailscale's split DNS): the machine's DNS does not depend on yggtail; `all` is enabled explicitly.
39. A fixed suffix is derived from a regular expression and registered as a routing domain; a suffix that is a public TLD is not registered, a suffix within a public domain produces a `net sign` warning (owner's decision, section 7.8).
40. `config check` accepts either an explicit file or an instance ID. `config default --json` prints the effective defaults as a JSON object.
41. If a rotation manifest removes its own signer, the node records the previous signer and the exact accepted envelope hash in local trust state. This permits revalidation of that envelope after restart. New envelopes always require a current root.
42. A second initial manifest announcement four seconds after a link appears lets the encrypted session finish establishing before waiting for periodic reconciliation.
43. The firewall also drops new TCP packets without SYN on mesh-bound output and forwarded egress. This prevents a server keepalive from recreating a revoked conntrack flow in the reverse direction.
44. Until a peer first advertises its serial, repeat the initial Have after session establishment. Exchange endpoint digests on activation and convergence to recover records missed while pending.
45. Direct-link activity sampling discounts control traffic by checking traffic at the IPv6 packet boundary. Gossip alone cannot keep an idle direct link open.
46. ObservedResp optionally carries a transport array `t` parallel to the addresses in `a`. This associates each observed port with its transport when peers have multiple link types. Untyped observations are usable when the link type is unambiguous.
