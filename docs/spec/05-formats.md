# 5. Data formats

## 5.1. Keys and fingerprints

- **Root and node ID** is SHA-256 of the raw 1,952-byte ML-DSA-65 public key,
  encoded as 64 lowercase hex characters.
- **Private key** on disk: PEM `PRIVATE KEY` (PKCS#8), permissions `0600`.
  Both root and node keys are seed-only ML-DSA-65 PKCS#8 keys.
- **Key fingerprint:**

  ```
  fp = lower(base32_nopad(sha256(pubkey)))[0:20], split into groups of 4 with "-"
  alphabet: standard RFC 4648 base32 in lowercase: a–z and 2–7
  example: k3fq-x2qa-7mde-pp6l-czta
  ```

  The fingerprint is printed in `status`, `keygen`, `join` and `net` commands.
  Fingerprints are for human verification. For both root and node this formula
  uses the ID directly as the digest. Commands that establish trust
  (`trust reset --root`) accept only full root IDs; a fingerprint is allowed
  where it merely selects an already known key (`net root remove`).

## 5.2. Signed envelope

Manifest envelope v2:

```json
{"v":2,"payload":"<base64 std>","sigs":[{"key":"<root ID hex>","pub":"<base64 std>","sig":"<base64 std>"}]}
```

- Each root signature is ML-DSA-65 over the original payload with context
  `yggtail-manifest-v2`. Validate the 32-byte root ID against SHA-256 of the
  1,952-byte public key and verify the 3,309-byte signature. Unknown root IDs
  are skipped before signature verification during acceptance. The
  authenticated-member missed-rotation diagnostic may verify a signature
  against the signer IDs listed in the rejected envelope.
- Endpoint records use the same ML-DSA-65 envelope v2 with context
  `yggtail-endpoint-v2` and exactly one node signature.
- The `payload` bytes are verified as is. JSON canonicalization is not needed
  and is not done.
- `sigs`: 1 to 8 signatures. The envelope is valid if at least one signature
  is made by a trusted key and is correct. Signatures by unknown keys are
  ignored.
- Strict form. Envelopes are stored and relayed verbatim, so a relaying member
  must not be able to change their bytes: the envelope must be exactly its
  compact encoding as written by the signer (keys in the order `v`, `payload`,
  `sigs` and `key`, `pub`, `sig`; no whitespace, unknown or repeated keys,
  trailing data or line breaks inside base64), and every signature entry must
  be well-formed: a 64-character lowercase hex ID equal to SHA-256 of its
  1,952-byte `pub`, a 3,309-byte `sig`, no ID twice (`net sign` refuses a key
  given twice). Anything else is rejected, not repaired. The order of the
  entries is not fixed, so a relay can still reorder them; that changes the
  hash, not the meaning. An entry of an unknown signer is not verified and
  stays allowed: during a rotation an envelope legitimately carries roots that
  a node does not trust yet. A relay can therefore still add well-formed
  entries of keys of its own up to the limit of 8, which bounds the envelope
  at 111,517 bytes.
- The manifest payload must not repeat a key in any object at any depth. The
  pre-signature header (id, serial, root keys) and the full parse would
  otherwise read different values from it.
- Multiple signatures are applied in a single call:
  `net sign --root-key-file a.key --root-key-file b.key`. Adding a signature
  to an already signed envelope is not needed and not supported.

## 5.3. Manifest

### Source (HJSON, written by the admin)

```hjson
{
  v: 3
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
  root_keys: ["<root ID hex>", "<root ID hex>"]
  nodes: [
    {
      name: "nas"
      key: "<node ID hex>"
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
      key: "<node ID hex>"
      tags: ["admin"]
    }
  ]
  acl: [
    { from: ["tag:admin"], to: ["*"], ports: ["*"] }
    { from: ["*"], to: ["tag:server"], ports: ["tcp/443", "tcp/22"] }
  ]
}
```

### Payload (JSON inside the envelope)

The payload is the same document in JSON, as produced by `encoding/json` from
a Go struct. Fields and validation rules:

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `v` | int | yes | 3 |
| `network.id` | string | yes | `^[0-9a-f]{6}$` |
| `network.base_domain` | string | yes | valid DNS name, 1–10 labels, no trailing dot, lowercase |
| `network.nameservers` | []string | no | 0–4 elements; each is an IP or `IP:port`, or `[IPv6]:port`; no zone, not unspecified (`0.0.0.0`, `::`) |
| `network.serial` | uint64 | yes | > 0 |
| `root_keys` | []string | yes | 1–8 unique root IDs |
| `nodes` | []object | yes | 1–250 elements (`net init` writes an empty list; `net sign` fails until a node is added) |
| `nodes[].name` | string | yes | `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`, unique |
| `nodes[].key` | string | yes | node ID, unique, does not match any of `root_keys` |
| `nodes[].tags` | []string | no | 0–32, each matching the same regexp as the name |
| `nodes[].domains` | []string | no | 0–64, see below |
| `acl` | []object | yes | 0–250 rules; an empty array is allowed and means "deny-all" (warning at `net sign`) |
| `acl[].from`, `acl[].to` | []string | yes | 1–64 selectors, grammar in section 5.3.1 |
| `acl[].ports` | []string | yes | 1–64 entries, grammar in section 5.3.1 |

`domains` entries:
- exact name: a valid DNS name; matches only itself;
- wildcard: `*.` + a valid DNS name; matches names with at least one label
  before the suffix, not the suffix itself.

Regular expressions (`re:`) are not supported (stage 6, task 6.13); an entry
starting with `re:` is not a valid DNS name, so such a manifest fails
validation at `net sign` and on nodes (package trust).

All names are converted to lowercase.

Overall limits:
- Payload is at most 40 KiB; this is checked at `net sign`. The compact
  ML-DSA-65 envelope with eight signatures is at most 111,517 bytes including
  JSON syntax and base64. Gossip splits it into chunks (section 6.2). In
  practice this is 150–250 nodes depending on the number of domains and ACL
  rules. Size is what is considered limiting; the limits on element counts are
  an upper bound.
- Unknown fields are an error at `net sign` and a warning when received on a
  node (for compatibility with future versions).

Errors at `net sign`:
- duplicate name or key;
- the same exact name in `domains` of two nodes;
- the same wildcard in `domains` of two nodes;
- an entry in `domains` (exact name or wildcard suffix) equals `base_domain`
  or lies under it: that namespace holds only the automatic names
  `<name>.<base_domain>` and `*.<name>.<base_domain>` (package dns);
- an entry in `domains` equals or lies under `ip6.arpa` or `in-addr.arpa`:
  with `"resolved"` it would take over reverse DNS of the whole machine;
- an entry in `network.nameservers` is inside the network prefix
  `fd<id>::/32`, has a zone (`%eth0`, which would also slip past that check)
  or is unspecified;
- two nodes have the same address or the same subnet (section 5.8; regenerate
  the key of one of them);
- an ACL selector refers to a nonexistent name or tag;
- invalid port entry.

Warnings at `net sign`:
- an ACL rule whose `to` does not match any node;
- a wildcard or `base_domain` with a single label (`*.com`, `lan`): the
  resolver of every node with `dns.system: "resolved"` takes over that whole
  top-level domain;
- `network.nameservers` is empty: nodes without resolved and without a local
  `dns.nameservers` cannot resolve external names.

### File `network.signed`

The envelope from section 5.2 with the manifest payload, on the admin's side.
A node keeps the same bytes in `trust.json` (section 5.5).

## 5.3.1. ACL rules

Every node interprets the `acl` array of the manifest by the same rules;
`yggtail acl check` and the nftables table of a node are computed by one
implementation (package `acl`).

```
selector = "*" | name | "tag:" tag | "subnet:*" | "subnet:" name | "subnet:tag:" tag
port     = "*" | "icmp" | proto "/*" | proto "/" N | proto "/" N "-" M
           ; proto = tcp | udp; N, M decimal, 1 <= N <= M <= 65535
```

A rule is `{ from: [selector...], to: [selector...], ports: [port...] }`. A
selector naming a node or tag that does not exist makes the manifest invalid.

- **Allow rules only**, order does not matter. Traffic is allowed if at least
  one rule allows it. An empty `acl` denies everything; "allow everything" is
  written explicitly: `{ from: ["*"], to: ["*", "subnet:*"], ports: ["*"] }`.
- **Selectors** expand to sets of prefixes: `*` = the addresses (`/128`) of
  all nodes; a name = that node's address; `tag:t` = the addresses of nodes
  tagged `t`. `subnet:` + any of these = the `/64` subnets of the same nodes
  (`subnet:*` = the subnets of all nodes). `*` never includes subnets.
- **The receiver filters.** A rule allows a packet when its source lies in the
  `from` set, its destination in the `to` set and it matches one of the
  `ports`. Node N enforces the rules whose `to` covers its own address
  (traffic to the node) or its own subnet (traffic forwarded into the subnet
  behind it); a sender applies no ACL.
- **Ports.** `*` = any traffic; `icmp` = ICMPv6 echo-request; `tcp/*`, `udp/*`
  = any port of that protocol; `tcp/N`, `tcp/N-M` = a destination port or an
  inclusive range (the same for `udp`).
- **Outside the rules.** Independent of `acl`, a receiver always admits
  replies of established connections and ICMPv6 errors (packet-too-big,
  destination-unreachable, time-exceeded, parameter-problem), always drops a
  new TCP connection that does not start with SYN, and with `dns.enabled`
  keeps the node's DNS resolver port closed to the network (section 13). A
  node with `firewall: "none"` enforces nothing.

Examples:

```hjson
acl: [
  # Admins anywhere and any way.
  { from: ["tag:admin"], to: ["*"], ports: ["*"] }
  # Everyone pings everyone.
  { from: ["*"], to: ["*"], ports: ["icmp"] }
  # Web and SSH on servers for all members.
  { from: ["*"], to: ["tag:server"], ports: ["tcp/80", "tcp/443", "tcp/22"] }
  # A port range for developers.
  { from: ["tag:dev"], to: ["tag:devbox"], ports: ["tcp/3000-3999", "udp/5353"] }
  # The home LAN behind the router.
  { from: ["tag:admin", "tag:family"], to: ["subnet:router"], ports: ["*"] }
  # Devices from that LAN reach nas over SSH.
  { from: ["subnet:router"], to: ["nas"], ports: ["tcp/22"] }
]
```

## 5.4. Endpoint record

Payload (JSON):

```json
{"v":2,"id":"a1b2c3","key":"<node ID hex>","seq":1796292000123,"endpoints":["quic://203.0.113.5:23235","tls://203.0.113.5:23235","quic://192.168.1.10:23235"],"nat":"cone","punch":true}
```

| Field | Rules |
| --- | --- |
| `seq` | uint64; the node sets `max(prev_seq + 1, unix_ms)` and saves `prev_seq` in its state |
| `endpoints` | 0–16 URIs up to 270 bytes long; schemes `quic`, `tls`; host is an IP or DNS name; port is required; no path, query or fragment |
| `nat` | `none` (external address equals local), `cone`, `symmetric` or `unknown` |
| `punch` | bool; `true` if the node accepts hole punching (`nat.hole_punching = true` in the config and hole punching is not disabled). Missing field = `false` |

Forbidden hosts in `endpoints`:
- loopback, unspecified, multicast, link-local (`fe80::/10`, `169.254.0.0/16`);
- the prefixes of the networks of this machine (section 5.8) and `200::/7`.

The envelope is signed with the node key, `context = "yggtail-endpoint-v2"`,
exactly one signature. The whole record envelope is at most 13,186 bytes;
larger ones are rejected.

A node accepts a record if:
- the envelope is valid and signed by the key from the `key` field;
- `id` matches the network id;
- `key` is in the current manifest;
- `seq` is greater than the saved one;
- all endpoints passed the filter. Invalid endpoints are dropped, and the
  record is accepted with the rest.

## 5.5. Node state `/var/lib/yggtail/<id>/`

Directory permissions `0700`.

| File | Format | Contents |
| --- | --- | --- |
| `node.key` | PEM | node private key, `0600` |
| `trust.json` | JSON | `{"v":5,"id":"a1b2c3","root_keys":["<root ID hex>"],"serial":7,"payload_sha256":"<hex>","manifest":"<base64 std of the envelope>"}` |
| `peers.cache` | JSON | see below |
| `seq` | text | last `seq` of its own endpoint record |
| `resolv.conf.orig` | text | only with `dns.system: "resolv.conf"` while the node owns `/etc/resolv.conf` ; named `resolv.conf.orig.restoring` while a restore writes it back (package dns) |

`trust.json` holds the trusted root IDs, the last accepted envelope
(`manifest`, verbatim) and the rollback floor: `serial` is the highest
accepted manifest serial and `payload_sha256` the SHA-256 of that envelope's
signed payload (the decoded `payload` bytes), so signature entries added to or
removed from the envelope do not change it. Every accepted manifest replaces
the whole file in one atomic write, so roots, floor and manifest never come
from different commits (package trust). A manifest is accepted only with a
serial above the loaded manifest's and above `serial`; a stored envelope that
does not decode, carries another id or whose payload does not match
`payload_sha256` is ignored, and any envelope of that payload with a signature
of a trusted root is accepted again while no manifest is loaded, so an
unreadable envelope never lowers the floor; while the manifest is loaded such
an envelope changes nothing. `join` writes the invite's manifest with its
serial and payload hash; absent fields read as 0. A version 4 file (floor
keyed on the envelope hash) is refused at start with a pointer to
`trust reset`. Only `trust reset` replaces the floor: with no manifest it
writes none, with `--manifest-file` the serial and hash of that file (section
15, item 50).

Backup: only `node.key` identifies the node (its address and subnet derive
from it, section 5.8). To restore a node on a clean machine, the admin issues
`net invite --name <name>` and the node joins with `--key-file node.key`;
`peers.cache` and `seq` are rebuilt. Losing `node.key` means a new key, a new
address and `net add-node` with the new key.

`peers.cache`:

```json
{"v":2,"records":{"<hex key>":<endpoint record envelope>},"dial":{"<hex key> quic://203.0.113.5:23235":{"last_ok":1796292000,"fails":0},"tls://192.0.2.1:443":{"last_ok":0,"fails":3}},"bootstrap":["quic://203.0.113.5:23235"]}
```

- `dial`: linkmgr's state of each endpoint as used for one member, keyed
  `<hex key> <URI>`, so an endpoint listed by two members has two states
  (package linkmgr); a bootstrap hint's state is keyed by the hint alone.
  Entries that match no current record or hint are dropped.

- `bootstrap`: address hints, pinned to a key with `?key=` or not: from the
  invite, `run --bootstrap`, `connect`. Up to 8 are kept (new ones evict old
  ones), they survive restarts. Used when the node has no links at all (in
  `pending` and in `active`, package linkmgr).
  `yggtail connect --forget <URI>` removes a hint.

Write rules:
- All files are written atomically: first to a temporary file, then `fsync`
  and `rename`.
- The cache is saved no more often than once per 30 s and when the node stops.
- On load, records of nodes that are not in the manifest are discarded.
- The cache never stops the node: an unreadable, malformed or other-version
  file is ignored with a warning (its entries are not reused) and replaced at
  the next save; a cached hint that no longer validates is dropped with a
  warning. An invalid `run --bootstrap` argument is still an error.

## 5.6. Invite

An invite is a file (stage 6, task 6.5; section 15, item 68), always encrypted
with a passphrase. `net invite --name` writes it as `<name>.invite` with
permissions `0600` (docs/usage.md); `join` reads it from a path or from stdin
(`-`). There are no invite strings or URIs.

File (JSON, at most 216,723 bytes):

```json
{"v":3,"kdf":{"alg":"scrypt","log2n":16,"r":8,"p":1},"salt":"<base64 std, 16 bytes>","nonce":"<base64 std, 24 bytes>","ct":"<base64 std>"}
```

- key: `scrypt(passphrase, salt, N=2^log2n, r, p, len=32)`; generated with
  `log2n = 16, r = 8, p = 1`; the decoder accepts `log2n` 15–16 (at most 64
  MiB of memory for a received file), `r` 8, `p` 1 and `alg` only `scrypt`;
- cipher: XChaCha20-Poly1305;
- AD: `yggtail-invite-v3` followed by the bytes `log2n`, `r`, `p`;
- the passphrase is at least 8 characters (checked when generating; section
  15, item 67).

Plaintext (JSON):

```json
{"v":3,"id":"a1b2c3","name":"laptop","root_keys":["<root ID hex>"],"bootstrap":["quic://203.0.113.5:23235?key=<node ID hex>","tls://vpn.example.com:443"],"manifest":"<base64 std of the manifest envelope>","key":"<hex of the 32-byte ML-DSA-65 seed>"}
```

| Field | Rules |
| --- | --- |
| `id` | network id |
| `name` | the node this invite is for; must be in `manifest.nodes` |
| `root_keys` | 1–8 root IDs; the manifest must be signed by one of these roots |
| `bootstrap` | 0–8 URIs with schemes `quic`, `tls`; they may carry `?key=<node ID hex>` (no other query parameters), which is dialed with key pinning (package linkmgr) |
| `manifest` | the signed manifest envelope (section 5.2), at most 111,517 bytes; `manifest.network.id == id` |
| `key` | optional: the node's private key seed. Present when the admin holds it (`keys/<name>.key` from `net add-node --generate-key`); absent for a node added with `--key HEX`, which supplies its key with `join --key-file` |

The manifest makes the joining node `active` at once and limits its links to
member keys from the first start; a newer manifest reaches it by gossip. The
whole plaintext, including the member list, is protected by the passphrase.

## 5.7. Local config

Described in package config.

## 5.8. Address scheme

Every node derives the same addresses from the manifest, so this is part of
the contract (scheme v2, section 15, item 57). Addresses map to keys only
through the manifest; the hash bits give uniqueness, not security.

```
 8 bits  24 bits       4 bits  92 bits
 fd    : <network id> : <type> : <hash bits>

 type 0 → node address    fdNN:NNNN:0xxx:xxxx:xxxx:xxxx:xxxx:xxxx   /128
 type 1 → node subnet     fdNN:NNNN:1xxx:xxxx::/64                  (28 hash bits)
 type 2–f reserved, dropped
 whole network            fdNN:NNNN::/32
```

- **Network id:** 24 random bits (`net init`), 6 lowercase hex characters.
- **Hash bits:** `h = BLAKE2b-256("yggtail-addr-v1" || node ID)`; the node
  address takes the first 92 bits of `h` after the type nibble, the subnet
  the first 28. Example (network `a1b2c3`): address
  `fda1:b2c3:0f3e:91c4:7a2d:5b18:c6e0:4d97`, subnet `fda1:b2c3:1f3e:91c4::/64`.
- **Collisions** of an address or a subnet between two nodes are a `net sign`
  error (section 5.3); the admin regenerates one key. Subnets collide about
  once in 10 000 at 250 nodes.
- **Reverse DNS zones:** `0.<id nibbles reversed>.d.f.ip6.arpa` for node
  addresses and `1.<…>` for subnets (for `a1b2c3`:
  `0.3.c.2.b.1.a.d.f.ip6.arpa`, `1.3.c.2.b.1.a.d.f.ip6.arpa`).
- **Default port:** `0x5a00 + <last byte of id>` (`a1b2c3` → 23235). Two
  instances on one machine with the same last byte collide; `run` refuses to
  start and the admin sets `listen`.
- Implementation: `address.NodeAddr`, `address.NodeSubnet`,
  `address.NetworkPrefix` (section 11, item 7).
