# 6. Protocols

## 6.1. Ext messages

A new session protocol type on top of ironwood. Changes to core are described
in section 11, item 3.

- Bytes in the session:
  `typeSessionProto, typeProtoExt(=0x80), subtype(1 byte), body`.
- `body` is JSON. Exceptions: `ManifestGet` and `ManifestData` have binary
  bodies defined in section 6.2.
- Maximum `body` size is 60 KiB. Larger messages are not sent; this is an error.
- **List messages are split.** `EndpointDigest`, `EndpointRecords` and
  `ObservedResp` are sent as several messages, each at most 60 KiB. The
  receiver processes each message independently; there is no reassembly.
  `EndpointGet` requests up to 64 keys; the response is split into as many
  `EndpointRecords` as needed (with records up to 13,186 bytes, at least 4
  records per message).
- Only messages from keys currently allowed by `KeyFilter` are accepted. In
  `pending` all keys are allowed, but only subtypes `0x01–0x03` are processed.
- Rate limit: at most 50 ext messages per second from a single key; excess
  ones are dropped.
- From stage 6: core checks `KeyFilter` synchronously before touching the
  rate-limit map, and handlers run in a fixed pool of 8 workers with a queue
  of 256 messages; when the queue is full, messages are dropped (section 11,
  item 3).

| subtype | Name | body | Response |
| --- | --- | --- | --- |
| `0x01` | `ManifestHave` | `{"serial":N,"hash":"<hex sha256 of the envelope>"}` | — |
| `0x02` | `ManifestGet` | envelope hash and missing-chunk mask | `ManifestData` |
| `0x03` | `ManifestData` | envelope chunk | — |
| `0x10` | `EndpointDigest` | `{"r":[["<hex key>",seq],…]}` | — |
| `0x11` | `EndpointGet` | `{"keys":["<hex key>",…]}` (up to 64) | `EndpointRecords` |
| `0x12` | `EndpointRecords` | `{"r":[<envelope>,…]}` | — |
| `0x20` | `ObservedReq` | `{"n":<uint64 nonce>}` | `ObservedResp` |
| `0x21` | `ObservedResp` | `{"n":nonce,"a":["<host:port>",…],"t":["quic",…],"l":["<link-id>",…]}` | — |
| `0x30` | `PunchOffer` | `{"n":nonce,"c":["<ip:port>",…]}` | `PunchAnswer` |
| `0x31` | `PunchAnswer` | `{"n":nonce,"c":["<ip:port>",…]}` | — |

## 6.2. Manifest gossip

- **Sending `ManifestHave`:** to all neighbors (`GetPeers`, `Up=true`) when a
  link is established and every 60 s ± 10 s.
- **Receiving `ManifestHave`:** if the serial is greater than its own and
  `hash` is not in the rejected cache, send `ManifestGet` to this neighbor. At
  most one outstanding request per (serial, hash) and one reassembly per
  authenticated neighbor. The request deadline is 10 s. The next serial is
  predictable, so any member can offer it with a false hash; such an offer
  holds only its own request and never delays an offer of another hash.
  Neighbors that offer the same serial and hash take turns, the one with the
  oldest failure first. A failure is a request that expired, was replaced by
  one for a higher serial or ended with the link, or a rejected envelope; it
  counts for all serials and for 10 min, across reconnects. So a single
  neighbor cannot hold back a manifest.
- **Rejected cache:** hashes of rejected envelopes (up to 64, kept for 24 h,
  in memory). Such an envelope is not requested again, except once from a
  member when it was seen only by push and its signer is unknown, and after
  any accepted manifest, which drops all unknown-signer entries (package
  trust).
- **`ManifestData` only on request.** The message is processed only if it is a
  response to its own `ManifestGet` sent to this neighbor no more than 10 s
  ago. Unsolicited `ManifestData` is dropped without parsing. This way a
  foreign key in `pending` cannot slip in an envelope (including to fake a
  missed rotation, package trust).
- **Chunk format.** ManifestGet is the announced SHA-256 hash (32 bytes)
  followed by a nonzero missing-chunk mask (one byte, bits 0–2); the initial
  mask is 7. The sender answers only for its current announced hash, otherwise
  it may send ManifestHave. Chunk payloads are 40 KiB, except the final
  shorter chunk. ManifestData is the hash (32 bytes), total envelope length
  (u32 BE), zero-based chunk index (one byte), and chunk payload. The maximum
  body is 40,997 bytes; at most three chunks cover the 111,517-byte envelope.

The receiver checks all lengths, requested hash, neighbor and index before
allocating reassembly. Duplicate and reordered chunks are accepted
idempotently. Missing chunks are requested again after 2 s without progress;
progress does not extend the 10 s deadline. On completion, verify the SHA-256
of the full envelope before parsing or signature verification. Expiry discards
partial state. The largest envelope therefore needs about 90 kbit/s of free
bandwidth; a typical one with a single signature needs about a tenth of it.

- **Receiving a complete `ManifestData` envelope:** verification per the rules
  of package trust.
  - If the manifest is accepted: save it, apply it and immediately send
    `ManifestHave` to all neighbors.
  - If rejected: log the reason (debug) and add the hash to the rejected
    cache. If the reason is a signature by an unknown key with a serial
    greater than the current one and the sender is a member of the current
    manifest, record it as the missed rotation unless one with a lower serial
    is already recorded; any accepted manifest clears the record (package
    trust).
- **Publishing:** the admin API `publishManifest` verifies and accepts the
  manifest locally like a regular `ManifestData`, after which it propagates by
  itself. A node that joins by an invite pushes its manifest to a member
  before linking (section 6.7).
- **Expected propagation time** with tens of nodes: seconds (each hop is Have
  → Get → Data, about two RTTs); with losses, up to 1–2 min thanks to the
  periodic `ManifestHave`.

```mermaid
sequenceDiagram
    participant A as Node A (new serial)
    participant B as Node B
    participant C as B's other neighbors
    A->>B: ManifestHave {serial, hash}
    Note over B: serial > own and hash<br/>not in the rejected cache
    B->>A: ManifestGet
    A->>B: ManifestData (chunks)
    Note over B: only as the answer to its own<br/>ManifestGet (10 s), then verified<br/>like any manifest (package trust)
    alt accepted
        B->>B: save, apply
        B->>C: ManifestHave {serial, hash}
    else rejected
        B->>B: hash into the rejected cache
    end
    Note over A,C: every 60 s ± 10 s each node repeats ManifestHave to all neighbors
```

## 6.3. Endpoint record gossip

- **`EndpointDigest`:** every 60 s ± 10 s and when a link is established, the
  node sends neighbors the list of `(key, seq)` of all known records,
  including its own.
- **Receiving `EndpointDigest`:** for keys whose seq is greater than the known
  one, send `EndpointGet`.
- **Its own record** is regenerated when the set of endpoints changes (checked
  every 30 s), but no more often than once per 10 s, and is immediately sent
  to neighbors via `EndpointRecords` without a request.
- **Immediate forwarding.** A node that accepted a new record (per the rules
  of section 5.4, i.e. with `seq` greater than the known one) immediately
  forwards it via `EndpointRecords` to all neighbors except the one it was
  received from. An already known record (same or lower `seq`) is not
  forwarded, so forwarding dies out on its own. Forwarding is batched: records
  accepted within 200 ms are sent in one message (split at 60 KiB, section
  6.1).
- **Receiving `EndpointRecords`:** the claimed key and `seq` are read from the
  payload first; a record is verified (ML-DSA-65) only if its key is a member
  other than the node itself, its `seq` is greater than the known one and it
  is the first such copy of the key in the message. Replayed and duplicate
  records therefore cost no signature check. linkmgr gets the accepted records
  of one message in one update; the local prefixes it needs are read from the
  interfaces at most once per 30 s.
- **Reconciliation** (`EndpointDigest` every 60 s) remains a safety net: it
  catches up records lost during forwarding and nodes that were offline.
- **Expected propagation time** with tens of nodes: seconds after a record is
  issued; up to 30 s until an address change is detected (the period of
  checking its own set). In the worst case, with losses, up to 1–2 min thanks
  to reconciliation.
- **Record removal:** the record of a node excluded from the manifest is
  removed immediately.
- **Use for dialing** (package linkmgr): a member's changed endpoint list is
  used at most once per 10 s; a list that arrives sooner waits, replaced by
  any newer one, and is used when the 10 s have passed. Gossip still accepts
  and forwards every record by `seq`. Dials to a member share a budget and a
  backoff kept per member key, not per address, so a member reissuing its
  record with new addresses gains no dials: at most 16 at once and one per 15
  s after that. A changed list that is used ends the member's backoff (its
  failure count stays), so a member back with a new address is dialed within
  10 s; the budget and the 10 s interval bound a churning record. A private or
  CGNAT address of a member's record is dialed only if it lies in a prefix of
  one of the node's own interfaces, the rule of the punch candidates (section
  6.6); public addresses and names are always dialed, whatever a name resolves
  to (section 15 item 135), bootstrap hints are not filtered (task 19.7).

## 6.4. Blind multicast beacons

- Group `[ff02::fd5a]:9001`. Socket with `SO_REUSEADDR`, as in upstream
  ([multicast_unix.go](../../src/multicast/multicast_unix.go)).
- Beacon key:
  `k_i = BLAKE2b-256("yggtail-beacon-v4" || root_ID_i || id_bytes)`, for each
  trusted root ID (32 bytes) and the three-byte network ID.
- Packet:
  `nonce(24) || XChaCha20-Poly1305(k, nonce, plaintext = version(u16 BE = 4) || port(u16 BE) || sender key(32), ad = "yggtail-beacon-v4" || id_bytes)`
  (76 bytes). Older beacon versions are rejected.
- **Sending:** on each allowed link-local interface, with upstream timing and
  one beacon per trusted root.
- **Receiving:** decrypt with each trusted root-derived key, discard local
  sender and nonmember sender IDs (pending without a manifest may dial any
  candidate). Dial the advertised link-local address with a pinned TLS
  endpoint. At most one attempt per source address, interface, sender key and
  advertised port per 10 s (4,096 tracked), so neither a replayed beacon nor a
  stale or forged one with the member's key and another port takes a slot of
  the member's own beacon from that address; a dial the dialer refused (not
  one already in progress) frees its slot. All beacon dials share one budget
  of 32 at once, refilled at 32 per 10 s; a second budget of the same size
  serves only pairs of address and key that once had an up link, and only at
  the port of the beacon whose link came up, so a flood of new pairs does not
  stop the redial of known members. A beacon from a sender that has an up link
  from that address costs no dial; a member without one whose dial fails costs
  one dial per 10 s (section 15 item 134).
- **Replay and visibility.** The beacon is a hint; the authenticated link
  handshake verifies the pin. Members and former members know the public root
  ID and may decrypt beacons, an accepted limitation.
- **Duplicate links.** The peer's key is unknown before the handshake, so both
  nodes may call each other simultaneously, and two links will appear.
  Ironwood allows several links with the same key, so this is not an error,
  but the extra link is closed: after the handshake, the node with the
  **larger** key closes its **outgoing** links to that key if it already has
  an incoming link with it. The node with the smaller key closes nothing. As a
  result, the outgoing link of the node with the smaller key remains. linkmgr
  applies the same rule to any duplicates (package linkmgr).
- **Link-local TLS listener** on the interface: as in upstream (`ListenLocal`).
- **Interfaces:** by default, all `up` interfaces with the multicast flag,
  except `exclude` from the config (package config). If `include` is set, only
  interfaces from it are used.

## 6.5. External address (observed address)

- The node sends `ObservedReq` to each neighbor when a link is established and
  every 5 min.
- The neighbor responds with the addresses from which it sees links from this
  node: `PeerInfo.RemoteAddr` of all its links with the sender's key (section
  11, item 6).
- The node collects responses per transport:
  - for `quic` links: the UDP address of the QUIC socket;
  - for `tls` links: the TCP address. It is used only as an endpoint candidate
    if the port matches the port of the `tls` listener and the same address is
    reported by at least two members with different keys and different IPs.
- A parallel array `l` identifies each link, `tls` and `quic`, using the hex
  encoding of 16 bytes from the TLS exporter
  `EXPORTER-yggtail-observed-link-v1` with empty context. The receiver matches
  it to the live link, its local socket and observer IP; a row without a known
  ID or with another transport is dropped.
- Senders split observations into independently usable messages of at most 128
  rows and 60 KiB each. A receiver replaces the previous sample on the first
  valid response to a new nonce and merges subsequent chunks, including
  reordered or duplicate deliveries.
- **Counting observers.** Views are counted per member key, never per source
  IP. The number of independent observers behind an address is the size of a
  maximum matching between its members and the distinct IPs each reported
  from: a member with links from two IPs (IPv4 and IPv6) counts once, and so
  do several members behind one IP. A member that reports conflicting
  addresses for one socket and address family abstains.
- **NAT type detection** per listening socket and address family from the UDP
  views:
  - fewer than two independent observers → `unknown`;
  - the address backed by the most independent observers wins if at least two
    back it and no other address has as many (a tie is `unknown`); if it is
    the local socket address → `none`, otherwise → `cone`; only that address
    is advertised;
  - no address backed by two observers (with at least two independent
    observers in all) and different ports → `symmetric`;
  - otherwise → `unknown`. The node reports `symmetric` only when every socket
    is `symmetric`, `none` or `cone` when any socket is. One lying member
    therefore cannot outvote an honest one; it can turn a `cone` into
    `unknown`, or into `symmetric` only when it is one of just two observers.
    Two observers suffice for `symmetric` so that a node with two public
    neighbors detects its symmetric NAT and two such nodes do not try to
    punch.
- Hole-punching candidates (section 6.6) from observed addresses need one
  member's view: every `quic` address a member reports for a listening socket
  is offered. Candidates go only to members over the session and pass the
  receiver's filter, so a planted one costs only probes, while a node with a
  single public neighbor can still punch. The two-observer rule applies to
  what enters the signed endpoint record and to the `none`/`cone`
  classification.
- External candidates for the endpoint record are described in section 6.5.1.

### 6.5.1. Endpoint record composition

Sources in priority order. When the limit of 16 entries is exceeded, the last
ones are dropped.

1. **`advertise`**: after expanding shorthands (package config). Announced as
   is, except for the host filter.
2. **UPnP / NAT-PMP**: `quic://<external IP>:<external port>` and `tls://…`
   for each obtained mapping (package natt).
3. **Observed:**
   - `quic://<observed>` when `nat ∈ {none, cone}`;
   - `tls://<observed>` if the port matches the port of the `tls` listener.
4. **Local addresses of the `quic` and `tls` listeners:**
   - listener on a specific IP → that IP;
   - listener on `::` or `0.0.0.0` → addresses of all up interfaces except
     `lo`, `yggtail-*`, `docker*`, `veth*`, `br-*`, `virbr*`.
   - From interface addresses, the following are taken:
     - global unicast IPv4 and IPv6;
     - private IPv4 (RFC 1918, `100.64.0.0/10`) and IPv6 ULA, except the
       prefixes of the networks of this machine. They are needed by nodes
       behind the same NAT and on the same LAN.
   - Not taken:
     - temporary (privacy) and deprecated IPv6 addresses: they change often;
     - anything cut off by the host filter of section 5.4 (link-local,
       loopback, the prefixes of the networks of this machine, `200::/7`).
   - Within this group, global addresses come before private ones.

**Never included:**
- link-local addresses: L2 neighbors are found by multicast;
- addresses cut off by the host filter.

**Assembling the record.** Duplicates are removed. The set is rebuilt every 30
s and when interface addresses change. If the set changed, a new record is
issued (section 6.3).

**Showing own endpoints** (task 6.17). Every time the set changes, the node
logs it at `info`, one line per endpoint, as a ready bootstrap URI with its
own key, its source and its scope, so the admin can copy it into `admin.hjson`
(docs/usage.md):

```
endpoints changed (seq 1796292000123), bootstrap URIs:
  quic://203.0.113.5:23235?key=<hex>  source=observed  scope=public  nat=cone
  tls://vpn.example.com:443?key=<hex>  source=advertise  scope=public
  quic://192.168.1.10:23235?key=<hex>  source=local  scope=lan
```

- `source`: `advertise`, `upnp`, `observed` or `local` (section 6.5.1, items
  1–4);
- `scope`: `public` for a global unicast IP or a DNS name, `lan` for a private
  IPv4 or ULA address. Only `public` URIs make sense in invites for other
  sites; `lan` ones help nodes in the same LAN;
- an empty set is logged as a warning: "no endpoints yet; other nodes cannot
  dial this node".

The same list is shown by `yggtail status` and returned by `getStatus` (field
`endpoints`). Right after startup it may contain only `local` entries:
observed addresses need answers from neighbors (section 6.5), UPnP needs the
router (package natt).

## 6.6. Hole punching

**When.** linkmgr wants a direct link with node B (package linkmgr), direct
connection to all of B's endpoints failed, A has `nat.hole_punching = true`,
B's endpoint record has `punch: true`, and `nat` ≠ `symmetric` for at least
one of them. If B nevertheless receives a `PunchOffer` while hole punching is
disabled (the record is stale), it silently ignores it, and A considers the
attempt failed after a 10 s timeout.

**Candidate exchange.**
1. A sends B (via the session, i.e. along the existing path in the network)
   `PunchOffer{n, c}`. `c` is A's external UDP candidates (observed by any
   member as in section 6.5, UPnP) and its private LAN addresses with the QUIC
   socket port, at most 16 entries.
2. B responds with `PunchAnswer{n, c}` and immediately starts hole punching.
3. Each side filters the peer's candidates before sending probes or dialing:
   the host filter of section 5.4 and `PeerFilter` apply; from stage 6 (task
   6.9), private and CGNAT candidates are used only if they lie in a prefix of
   one of our own interfaces. Excess entries beyond 16 are dropped.
4. A starts hole punching when it receives the response.

**Hole punching.**
- For 10 s, each side sends a probe packet every 100 ms from the **shared**
  QUIC UDP socket to each of the peer's candidates.
- Probe packet: `0x00 || "YTP1" || nonce(8)`. The first byte is `0x00` (QUIC
  bit `0x40` is cleared), so quic-go hands the packet to
  `Transport.ReadNonQUICPacket` rather than to the QUIC stack.
- The side with the smaller public key (byte comparison) is the **client**.
  200 ms after hole punching starts, the client calls
  `Call("quic://<candidate>?key=<hex B>")` (core, section 11 item 2) in
  parallel for each candidate; the first successful link wins. The other side
  only sends probe packets; its QUIC listener accepts the connection the usual
  way.

```mermaid
sequenceDiagram
    participant A as Node A (smaller key: client)
    participant N as Network (relayed session)
    participant B as Node B
    Note over A: direct dials to all of B's endpoints failed
    A->>N: PunchOffer {n, A's candidates}
    N->>B: PunchOffer
    B->>N: PunchAnswer {n, B's candidates}
    N->>A: PunchAnswer
    Note over A,B: both filter candidates (host filter, PeerFilter, own prefixes)
    par for 10 s, every 100 ms, from the shared QUIC socket
        A-->>B: probe 0x00 "YTP1" nonce
    and
        B-->>A: probe 0x00 "YTP1" nonce
    end
    Note over A: +200 ms
    A->>B: Call quic://candidate?key=B (all candidates in parallel)
    B-->>A: QUIC accepted by the listener: first link wins
```

**Limits.**
- At most one hole punching attempt with a given node at a time, and no more
  often than one attempt per 2 min per pair (backing off up to 30 min on
  repeated failures).
- Failure is normal: traffic goes via relaying through the network.

## 6.7. Manifest push before linking

A node that holds a newer manifest than the network (typically a node that has
just joined by an invite, docs/usage.md) delivers it itself, so adding a node
needs no `net publish` (task 6.20; section 15, item 73). A link cannot be used
for this: members reject the new key in `KeyFilter`, and a link would make the
stranger part of ironwood routing. The push therefore runs on a separate short
connection that never becomes a link.

**Transport.** The same `quic` and `tls` listeners and ports, with the ALPN
protocol `yggtail-manifest-v1` instead of the link protocol (section 11, item
12). It passes through SNI passthrough proxies unchanged (package node).

**Exchange.** All yggtail links, node pushes and admin publishes require TLS
1.3 with X25519MLKEM768 on both TLS and QUIC.

1. The client opens a TLS or QUIC connection with ALPN `yggtail-manifest-v1`
   and checks that the server's ML-DSA-65 certificate is self-signed and
   derives the expected node ID (the self-signed certificate is generated from
   the ML-DSA-65 node key, so the TLS handshake proves key possession).
2. The client sends `len(u32 BE) || envelope`, the raw manifest envelope
   (section 5.2), at most 111,517 bytes.
3. The server answers one byte and closes: `0` accepted, `1` not newer (its
   serial is ≥), `2` rejected (signature, id, schema, size).

```mermaid
sequenceDiagram
    participant N as Joining node N (no links yet)
    participant M as Member M (pinned in N's invite)
    participant O as Other members
    N->>M: TLS / QUIC, ALPN yggtail-manifest-v1
    M-->>N: certificate of M's node key
    Note over N: certificate key = pinned key,<br/>else abort before sending
    N->>M: len (u32) + manifest envelope
    Note over M: verified like ManifestData:<br/>trusted root signature, same id, higher serial
    M-->>N: verdict 0 (accepted) and close
    M->>O: ManifestHave (gossip)
    N->>M: link dial (authenticated handshake, section 11 item 10)
    Note over M: N's key is now a member: KeyFilter accepts
```

**Server rules.**
- The envelope is verified and accepted exactly like `ManifestData` (package
  trust): signed by a currently trusted root key, matching id, higher serial.
  The signature is checked before the payload is parsed.
- An accepted manifest is applied and announced by gossip (`ManifestHave`) as
  usual; the pusher's key, now a member, can link.
- A rejected envelope goes to the rejected cache (section 6.2). It is never
  recorded as a missed rotation: the sender is not a member (package trust,
  finding L6).
- Limits: at most one push per source per 10 s, where a source is an IPv4
  address, a link-local address or the /64 of another IPv6 address (one host
  usually holds a whole /64; an IPv4 /24 is shared by unrelated hosts and by
  the nodes of one LAN), counted when the length prefix arrives; a connection
  from a network seen within 10 s is closed without reading. The length prefix
  must arrive within 2 s; only then does the connection take one of 4
  concurrent push slots, so connections that send nothing hold only the
  node-wide pending-inbound budget of core (section 11) and never keep a push
  out. A connection that finds all 4 slots taken is closed without a verdict.
  The body must then keep pace: 2 s after the length prefix plus one second
  per 20 KiB received so far, so a body that falls behind 20 KiB/s after a 2 s
  grace loses its slot: one that sends nothing after the prefix within about 2
  s, the largest envelope at that pace after about 7.5 s. A push therefore
  needs about 164 kbit/s for the largest envelope. The whole exchange ends 10
  s after accept.
- Nothing else is accepted or answered on this protocol. The server reveals
  only the one-byte verdict.

**Client rules.**
- A node pushes only while it has no links, and only to a destination whose
  key it knows and which is a member of its own manifest: a bootstrap hint
  with `?key=` or an endpoint from an endpoint record. An unpinned hint never
  gets a push, because the manifest lists the members and would leak to
  whoever holds the address.
- Before dialing such a destination, the node pushes its current manifest once
  per (destination key, serial); then it dials as usual (package linkmgr). A
  verdict `0` or `1` is logged at `debug`, `2` at `warn`.
- A push failure (timeout, wrong certificate key, verdict `2`) does not block
  dialing.

**Effect.** The node that joins with an invite carries the manifest that
contains it into the network. `net publish` remains for changes that no
joining node carries: removals and edits of ACL, tags, domains or DNS. It uses
the same push from the admin machine (see "Admin push" below). A newer
manifest still spreads through gossip in all cases.

**Admin push** (`net publish`, task 6.21). The admin machine is a push client
without being a node: it pushes `network.signed` to each URI with `?key=` from
`bootstrap` in `admin.hjson` (or from `--to`), checks the server certificate
key against the pinned key, and uses a fresh ephemeral TLS key of its own (the
server does not care who pushes). Unpinned URIs are skipped with a warning; a
pinned key that is not a node of the manifest stops the command before
anything is sent. A member is one destination however many URIs pin it: its
URIs are tried in order, 10 s each, until one answers, so its one push per
source per 10 s is not spent twice. Members are tried in parallel, at most 8
at a time. The command succeeds only when every member (or `--require N` of
them) accepted or already holds the manifest (section 15 item 138).

## 6.8. Hybrid end-to-end sessions

Only endpoints participate. The router forwards opaque payloads. The core
selects this protocol and the identity suite for the entire network when it is
constructed. There is no suite list or fallback. Use Go's X25519, ML-KEM-768,
HKDF-SHA-256, HMAC-SHA-256 and the IETF ChaCha20-Poly1305 AEAD from
`golang.org/x/crypto/chacha20poly1305.New` (32-byte keys, 12-byte nonces,
16-byte tags). This choice supports ARM and MIPS systems without constant-time
hardware AES. All random values come from crypto/rand. Every rekey generates
both ephemeral key pairs again.

**Wire.** One Ironwood payload contains one message. Integers are unsigned
big-endian. Handshake header H is version (1 byte, 1), type (1 byte), mode (1
byte, 0 setup or 1 rekey), initiator ID I (32), responder ID R (32), parent
epoch (16, all zero for setup), and random attempt A (16), 99 bytes total.
Reject self IDs, wrong local ID, wrong source ID for the sender role, unknown
values, wrong lengths or trailing bytes before crypto. P is the fixed inline
key length (0 for Ed25519, 1952 for ML-DSA-65), S the signature length (64 or
3309). With P=0 the ID supplies the public key. Otherwise derive the ID from
the inline key and compare before signature verification.

| Type | Sender | Body after H | Body bytes |
| --- | --- | --- | --- |
| 1 Probe | I | zero padding | 32 |
| 2 Cookie | R | cookie | 32 |
| 3 Init | I | cookie, X25519 public, ML-KEM encapsulation key, inline public, signature | 1248+P+S |
| 4 Reply | R | X25519 public, ML-KEM ciphertext, inline public, signature | 1120+P+S |
| 5 Finish | I | initiator confirmation MAC | 32 |
| 6 Ack | R | responder confirmation MAC | 32 |

For mode 1 only, append a 16-byte outer tag to every flight: the first 16
bytes of HMAC-SHA-256 under the parent epoch's directional rekey key over H ||
body. The table, signature preimages, transcript and confirmation MACs exclude
this outer tag. Verify it before cookie service, signature work or admission
to reserved rekey resources. A byte-identical cached Finish is the sole
exception after parent replacement. Drop any other rekey with a missing or
non-current parent.

Cookie = HMAC under a random process-local secret of ASCII "yt-cookie-v1", H
for Probe, and the current 10-second time bucket (u64). Accept current and
previous buckets, check in constant time. Cookies bind to IDs and attempts,
not transient paths. Role derives from type. Duplicate Probes receive the same
cookie within a bucket. Cookie and Probe are equal size. Probe/Cookie are
excluded from the transcript except for the cookie repeated inside Init.

**Transcript and secrets.** Concatenation is in the printed order. All labels
are the exact ASCII bytes shown without a terminator. Let U be Init through
the inline public key, excluding its signature. The initiator signs
"yt-sig-v1" || version || type || role (one byte each, role 0 for I, 1 for R) ||
I || R || SHA256(U). Use identity context "yggtail-session-init-v1". For
Reply, V is Reply through its inline public key. Sign the same framing with
Reply's type and role and SHA256(complete Init || V), context
"yggtail-session-reply-v1". Both signatures cover mode, parent and attempt
through the transcript.

R verifies Init before generating its ephemeral X25519 key or encapsulating to
the ML-KEM key. I verifies Reply before X25519 or decapsulation. Reject
invalid encodings and any X25519 error. For T = SHA256(complete Init ||
complete Reply), extract PRK = HKDF-Extract(salt=T, IKM=X25519 shared secret ||
ML-KEM shared secret), 32 bytes per secret. Expand with info "yt-session-v1/" ||
label || T. Labels "i-key" and "r-key" yield 32-byte sending keys, "i-iv" and
"r-iv" yield 12-byte IVs, "i-confirm" and "r-confirm" yield 32-byte
confirmation keys, "i-rekey" and "r-rekey" yield 32-byte directional rekey
keys, and "epoch" yields a 16-byte identifier. Abort the attempt on a zero
epoch or a collision with a retained epoch for this peer. Finish and Ack are
HMAC under the corresponding confirmation key of H for that message || T. Use
constant-time comparison. No application data travels in a handshake.

**Data.** Header D = version 1 || type 7 || epoch (16) || sequence (u64), 26
bytes. Ciphertext follows with its tag. AAD = D || sending ID || receiving ID.
Nonce = directional IV XOR (four zero bytes || sequence). Sequence starts at
zero per direction and epoch. Serialize allocation across writers and never
reuse a sequence, even after a failed write. Advertise the underlying payload
MTU minus 42 bytes. Reject oversized or truncated packets before decrypting.
Each receive direction keeps a 1024-packet bitmap with highest accepted
sequence. Discard duplicates and older packets. Advance or mark the window
only after a successful tag check; a forged high sequence cannot move it.

**State and reliability.** Preserve the active epoch while a replacement is
pending. I sends Probe, accepts Cookie only for its own outstanding attempt,
creates and caches signed Init, and waits for Reply. R validates the cookie
and signature before allocating half-open state. It caches the exact Init
digest, Reply and candidate keys. I verifies Reply, derives candidate keys,
sends Finish and waits for Ack. R installs the candidate on valid Finish and
caches the exact Ack. After sending Finish, I installs on valid Ack or on the
first fresh type 7 packet authenticated with the live candidate’s R-to-I key.
Apply the same admission, deadline and parent checks to either confirmation.
Atomically promote the candidate and its replay window, then process that
packet once under the normal data rules. A later Ack or duplicate data packet
cannot reinstall the epoch. Retry the last outstanding flight after 250 ms,
then double up to 2 s, with a hard 8 s deadline from attempt creation.
Duplicates of exact Init, Reply or Finish replay the cached response under the
output limits. A duplicate must never derive fresh keys or reset a counter.
Keep the digest of the complete accepted Finish (including its outer tag) and
its serialized Ack for 10 s. After checking current admission, look up this
exact duplicate before checking the parent or active candidate. No
confirmation key is required to resend it. Other out-of-order messages are
dropped. Expiry releases candidate state. A later attempt has fresh A and
fresh ephemeral keys.

Reserve a spent-attempt entry before accepting a cookie-valid, signed Init.
Key it by (I,R,mode,parent,A) and retain it until the end of the second bucket
in which its cookie is valid. During this interval replay only an exact cached
flight; otherwise drop the reused attempt even if its candidate expired. Never
regenerate a candidate from it. Cap spent entries at 8 per peer and 512 total,
partitioned like the work queues below; reject additional attempts until space
expires. Invalidate the candidate after its deadline even if a duplicate
arrives.

A verified new setup Init preempts a rekey candidate; a rekey cannot preempt
setup. For two attempts from the same initiator at the same priority keep the
current attempt until its deadline. If both endpoints initiate for the same
parent, prefer the lexicographically smaller initiator ID, but cancel the
competing local attempt only after verifying a fresh signed Init with a valid
cookie. A forged Probe cannot cancel an attempt. A rekey requires the current
parent epoch at creation and again immediately before installation. Serialize
install per peer. Expire the old receive epoch after 2 s for reordered data,
preserving its replay window. A restarted endpoint discards all epochs and
initiates mode 0 with fresh randomness. A fresh setup outranks rekey on
confirmation. Invalidate competing candidates at installation. Never tear down
an active epoch on an unauthenticated error. For an unknown epoch, send no
data or handshake response to the unknown packet. The endpoint with outbound
demand initiates setup if it lacks keys.

**One-way traffic and restart.** A nonempty, fresh authenticated data packet
arms a single reply timer for 10 s after the first unanswered packet. Further
incoming data cannot postpone it. Sending application data on the current
epoch clears it. A subsequent fresh nonempty packet can arm it again. If still
armed at expiry, send one ordinary type 7 packet with empty plaintext (42
bytes on the wire) and clear it. This keepalive consumes a fresh sequence and
passes the normal tag and replay checks. Consume it inside the session; it
never reaches the application or arms a reply timer.

Sending application data arms a 15 s peer-silence timer on the first
unanswered send. Later sends cannot postpone it. A fresh authenticated peer
packet for the current epoch (including a keepalive or a fresh,
outer-tag-verified rekey flight) clears it; duplicates, setup Cookies and old
epochs cannot clear it. At expiry immediately initiate mode 0, superseding any
pending rekey. The old epoch becomes receive-only until replacement or expiry.
Application writes during recovery count as outbound demand and keep fresh,
bounded 8 s setup attempts running, paced by the setup backoff below. Late
authenticated traffic on that epoch cannot re-enable sending. With a reachable
peer and no packet loss, recovery takes about 15 s plus one handshake. Unknown
epochs still elicit no reply.

**Idle expiry.** Use monotonic elapsed time. Initialize the idle clock on each
confirmed mode 0 setup. Refresh it only on sending nonempty application data
or accepting fresh nonempty application data. Keepalives and rekeys preserve
this clock. A confirmed session is active for 180 s after that activity. At
180 s disable its sending key, cancel its rekey, keepalive and silence timers,
and fix a receive-key erasure deadline 30 s later. Fresh late application data
may be delivered once during this interval. It cannot extend that deadline,
rearm the old timers or reactivate sending. Use fresh setup for a required
reply. At 210 s of inactivity erase all remaining epoch keys, replay state and
timers without rekey. Check deadlines before processing new traffic, including
after a suspended process resumes. New outbound demand after send expiry
starts mode 0. The receive margin accommodates asymmetric observation of the
last datagram; a lost final send is covered by the 15 s silence timer.

**Rekey limits.** For active sessions, schedule rekey 10 minutes after epoch
installation, including on receive-only workloads with ongoing application
traffic. Trigger earlier at 64 GiB of plaintext or 2^30 sealed packets in
either sending direction. Count keepalives and failed writes once sealed. Stop
sealing before a packet would exceed 128 GiB or 2^31 packets, and at age 12
minutes. After an unsuccessful rekey, discard the candidate and wait 1 s
before retrying with a new attempt ID and fresh ephemeral keys while the
session remains active and below the hard limits. Silence recovery and hard
limits take precedence over this pause and any pending rekey. At a hard limit
disable sending on the epoch, cancel rekey and start mode 0 immediately if
there is outbound demand, otherwise on the next write. Only replacement resets
the counters. At 1 Gbit/s the soft byte limit allows roughly nine minutes
between exchanges. These are operational per-key limits: directional sequence
allocation supplies a distinct nonce for every invocation, the hard packet cap
is far below the 64-bit sequence space, and each MTU-sized packet is far below
the cipher’s per-nonce block limit. [RFC 8439
§2.8](https://www.rfc-editor.org/rfc/rfc8439#section-2.8)

**Admission and work limits.** Consult the current immutable membership
snapshot before reserving state, queuing work, generating keys or answering.
Active members may exchange sessions. In pending, only peers of existing
locally initiated, authenticated bootstrap links qualify, and the stored
manifest, when present, must list the peer. A removed peer may use an already
authenticated link during the existing 10 s grace. These exceptional sessions
carry only manifest gossip permitted by sections 6.2 and 13. Enforce this on
send and after decryption on receive, before application dispatch. During
grace the remaining member can send ManifestHave for the accepted removal,
accept ManifestGet from the removed peer, and return the requested
ManifestData (including its chunks); the peer uses its currently accepted
manifest and ordinary solicited-gossip checks until it accepts the removal,
then applies the resulting membership state. All other ext and tun data are
refused. Membership transitions reclassify existing sessions immediately: every
send, receive and delivery checks the current snapshot. When authorization
ends, the session loop erases the state within 1 s (section 15 item 189).
Routing announcements remain independent of membership.

Use one candidate per peer and 64 total; bounded ID-indexed entries may be
allocated only for admitted IDs. Each mode's 32 candidates split into 16 for
locally initiated attempts and 16 for verified inbound Inits; neither side can
take the other's slots. A local attempt takes its slot when its first Cookie
arrives, before charging work tokens; without a free slot it drops the Cookie
and keeps retrying its Probe. Until then it holds only its header and Probe,
bounded by the 1024-peer state cap, and its retries are charged to the
cached-retransmit budgets, so a destination that does not answer never holds a
slot. Mode 0 Cookies are not authenticated: a member that answers Probes
without completing, or a node on the path that forges Cookies, still holds one
local slot per destination for the 8 s attempt, at the duty cycle the backoff
allows. After a locally initiated setup attempt expires, the next setup to
that peer waits 1 s, doubling per consecutive failure up to 16 s; any
confirmed epoch resets it, and inbound setups are not delayed by it.
Independent token buckets refill continuously. Mode 0 Cookie replies use one
global bucket of 4096/s, burst 4096. Mode 1 Cookie replies have independent
buckets of 8/s burst 8 per authenticated peer and 128/s burst 128 globally.
Check the current parent and verify the outer tag before allocating or
charging either mode 1 bucket. Setup Probes cannot spend this budget. A setup
Probe costs one cookie HMAC, produces at most its own size in reply, and
allocates or charges no per-ID state. Its claimed source is unauthenticated.
Cached retransmits use separate budgets of 8/s burst 8 per ID and 128/s burst
128 globally. Bound per-ID limiter entries to the current membership plus
authorized exceptions, with a hard cap of 1024 active limiter entries; never
evict an unexpired bucket to admit a new ID. Expire a full idle bucket after
20 s. Before signature verification, signing, key generation, encapsulation or
decapsulation reserve work tokens (one per operation), 24/s burst 24 per ID
and 256/s burst 256 globally. Limit concurrent expensive jobs to one per ID
and four total, with a round-robin queue of at most one job per admitted ID
and 64 jobs total. Reserve half of each global queue, candidate, spent-entry
and limiter-entry capacity, two workers, and half of the global work and
cached-retransmit token rates and bursts for established rekeys bearing a
valid outer tag. Local scheduled rekeys also qualify. Within the reserved
partition service admitted active peers round-robin; never charge that
partition for a failed outer MAC. Admit ordinary setups only to the other
half. On exhaustion drop without another response or allocation. Recheck
authorization before publishing a result. Separate established data processing
from handshake workers; reject unknown epochs, bad tags and replay silently.
Never evict an established session for an unconfirmed handshake. Cached
retransmission must match the complete prior flight, including sender role and
transcript. Limit outbound plaintext waiting for a session to one MTU in at
most 16 datagrams per peer and 64 MTUs total; excess datagrams drop.

**Erasure.** Release ephemeral private keys as soon as both secrets have been
derived; clear owned byte buffers for shared secrets, PRK and temporary output
after expansion. Keep confirmation keys only until the associated flight has
been validated or the attempt expires; retain serialized Ack for duplicate
Finish. Drop failed, superseded, expired and revoked candidates, including
queues. Erase parent directional rekey keys on replacement (cached frames
suffice for duplicates). Destroy sending keys on replacement and receiving
keys on overlap expiry. On shutdown discard all epochs, cookies and pending
flights. Do not persist secrets, counters or ticket state. Clear owned buffers
on disposal and release Go opaque key/AEAD objects; Go does not guarantee
physical zeroization of all runtime copies.
