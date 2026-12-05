# 6. Protocols

## 6.1. Ext messages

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

## 6.2. Manifest gossip

- **Sending `ManifestHave`:** to all neighbors (`GetPeers`, `Up=true`) when a link is established and every 60 s ± 10 s.
- **Receiving `ManifestHave`:** if the serial is greater than its own and `hash` is not in the rejected cache, send `ManifestGet` to this neighbor. At most one `ManifestGet` per serial per 10 s; on a 10 s timeout, ask another neighbor with the same serial.
- **Rejected cache:** hashes of rejected envelopes (up to 64, kept for 24 h, in memory). Such an envelope is not requested again.
- **`ManifestData` only on request.** The message is processed only if it is a response to its own `ManifestGet` sent to this neighbor no more than 10 s ago. Unsolicited `ManifestData` is dropped without parsing. This way a foreign key in `pending` cannot slip in an envelope (including to fake a missed rotation, package trust).
- **Receiving `ManifestData`:** verification per the rules of package trust.
  - If the manifest is accepted: save it, apply it and immediately send `ManifestHave` to all neighbors.
  - If rejected: log the reason (debug) and add the hash to the rejected cache. If the reason is a signature by an unknown key with a serial greater than the current one and the sender is a member of the current manifest, record it as the last missed rotation (package trust).
- **Publishing:** the admin API `publishManifest` verifies and accepts the manifest locally like a regular `ManifestData`, after which it propagates by itself. A node that joins by an invite pushes its manifest to a member before linking (section 6.7).
- **Expected propagation time** with tens of nodes: seconds (each hop is Have → Get → Data, about two RTTs); with losses, up to 1–2 min thanks to the periodic `ManifestHave`.

```mermaid
sequenceDiagram
    participant A as Node A (new serial)
    participant B as Node B
    participant C as B's other neighbors
    A->>B: ManifestHave {serial, hash}
    Note over B: serial > own and hash<br/>not in the rejected cache
    B->>A: ManifestGet
    A->>B: ManifestData (envelope)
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

- **`EndpointDigest`:** every 60 s ± 10 s and when a link is established, the node sends neighbors the list of `(key, seq)` of all known records, including its own.
- **Receiving `EndpointDigest`:** for keys whose seq is greater than the known one, send `EndpointGet`.
- **Its own record** is regenerated when the set of endpoints changes (checked every 30 s), but no more often than once per 10 s, and is immediately sent to neighbors via `EndpointRecords` without a request.
- **Immediate forwarding.** A node that accepted a new record (per the rules of section 5.4, i.e. with `seq` greater than the known one) immediately forwards it via `EndpointRecords` to all neighbors except the one it was received from. An already known record (same or lower `seq`) is not forwarded, so forwarding dies out on its own. Forwarding is batched: records accepted within 200 ms are sent in one message (split at 60 KiB, section 6.1).
- **Reconciliation** (`EndpointDigest` every 60 s) remains a safety net: it catches up records lost during forwarding and nodes that were offline.
- **Expected propagation time** with tens of nodes: seconds after a record is issued; up to 30 s until an address change is detected (the period of checking its own set). In the worst case, with losses, up to 1–2 min thanks to reconciliation.
- **Record removal:** the record of a node excluded from the manifest is removed immediately.

## 6.4. Blind multicast beacons

- Group `[ff02::fd5a]:9001`. Socket with `SO_REUSEADDR`, as in upstream ([multicast_unix.go](../../src/multicast/multicast_unix.go)).
- Beacon key: `k_i = BLAKE2b-256("yggtail-beacon-v1" || root_key_i || id_bytes)` (`id_bytes` = the 3 bytes of the network id) for each trusted root key `i`.
- Packet: `nonce(24) || XChaCha20-Poly1305(k, nonce, plaintext = version(u16 BE = 1) || port(u16 BE), ad = "yggtail-beacon-v1" || id_bytes)`. That is 44 bytes, none of which is plaintext data.
- **Sending:** on each allowed interface with a link-local address. Interval and randomization as in upstream (`_announce`). If there are several trusted root keys, one beacon is sent per key.
- **Receiving:** packets from the machine's own addresses (any address of any of its interfaces) are dropped immediately: the beacon contains no key, so one's own beacon cannot be filtered out by key as in upstream (the own-key check in `Multicast.listen`). Other packets are tried for decryption with each `k_i`. If decryption fails, the packet is silently dropped.
  - After successful decryption: if there is no link with this `fe80::…%iface` yet, call `CallPeer("tls://[fe80::x%iface]:port")` without a bound key; `KeyFilter` will do the check.
  - At most one attempt per source address per 10 s.
- **Replaying a beacon** from a foreign address only leads to a handshake with a non-participant, which `KeyFilter` will reject. Replay protection is not needed.
- **Beacon v2 (stage 6, task 6.4).** Plaintext becomes `version(u16 BE = 2) || port(u16 BE) || sender public key(32)`, the packet is 76 bytes. The receiver dials only if the key is in its manifest (or, without a manifest, any key) and dials `tls://[fe80::x%iface]:port?key=<hex>`. A replayed beacon now leads to a pinned dial that fails the authenticated handshake (section 11, item 10). Own beacons are also dropped by key. v1 beacons are ignored.
- **Known limitation.** The beacon key is derived from the public root key, which is known to all participants, invite holders and excluded nodes. They can decrypt beacons and see that there is a network participant on the LAN. They still cannot connect (`KeyFilter`), so this is accepted.
- **Duplicate links.** The peer's key is unknown before the handshake, so both nodes may call each other simultaneously, and two links will appear. Ironwood allows several links with the same key, so this is not an error, but the extra link is closed: after the handshake, the node with the **larger** key closes its **outgoing** links to that key if it already has an incoming link with it. The node with the smaller key closes nothing. As a result, the outgoing link of the node with the smaller key remains. linkmgr applies the same rule to any duplicates (package linkmgr).
- **Link-local TLS listener** on the interface: as in upstream (`ListenLocal`).
- **Interfaces:** by default, all `up` interfaces with the multicast flag, except `exclude` from the config (package config). If `include` is set, only interfaces from it are used.

## 6.5. External address (observed address)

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

### 6.5.1. Endpoint record composition

Sources in priority order. When the limit of 16 entries is exceeded, the last ones are dropped.

1. **`advertise`**: after expanding shorthands (package config). Announced as is, except for the host filter.
2. **UPnP / NAT-PMP**: `quic://<external IP>:<external port>` and `tls://…` for each obtained mapping (package natt).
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

**Showing own endpoints** (task 6.17). Every time the set changes, the node logs it at `info`, one line per endpoint, as a ready bootstrap URI with its own key, its source and its scope, so the admin can copy it into `admin.hjson` (docs/usage.md):

```
endpoints changed (seq 1796292000123), bootstrap URIs:
  quic://203.0.113.5:23235?key=<hex>  source=observed  scope=public  nat=cone
  tls://vpn.example.com:443?key=<hex>  source=advertise  scope=public
  quic://192.168.1.10:23235?key=<hex>  source=local  scope=lan
```

- `source`: `advertise`, `upnp`, `observed` or `local` (section 6.5.1, items 1–4);
- `scope`: `public` for a global unicast IP or a DNS name, `lan` for a private IPv4 or ULA address. Only `public` URIs make sense in invites for other sites; `lan` ones help nodes in the same LAN;
- an empty set is logged as a warning: "no endpoints yet; other nodes cannot dial this node".

The same list is shown by `yggtail status` and returned by `getStatus` (field `endpoints`). Right after startup it may contain only `local` entries: observed addresses need answers from neighbors (section 6.5), UPnP needs the router (package natt).

## 6.6. Hole punching

**When.** linkmgr wants a direct link with node B (package linkmgr), direct connection to all of B's endpoints failed, A has `nat.hole_punching = true`, B's endpoint record has `punch: true`, and `nat` ≠ `symmetric` for at least one of them. If B nevertheless receives a `PunchOffer` while hole punching is disabled (the record is stale), it silently ignores it, and A considers the attempt failed after a 10 s timeout.

**Candidate exchange.**
1. A sends B (via the session, i.e. along the existing path in the network) `PunchOffer{n, c}`. `c` is A's external UDP candidates (observed, UPnP) and its private LAN addresses with the QUIC socket port, at most 16 entries.
2. B responds with `PunchAnswer{n, c}` and immediately starts hole punching.
3. Each side filters the peer's candidates before sending probes or dialing: the host filter of section 5.4 and `PeerFilter` apply; from stage 6 (task 6.9), private and CGNAT candidates are used only if they lie in a prefix of one of our own interfaces. Excess entries beyond 16 are dropped.
4. A starts hole punching when it receives the response.

**Hole punching.**
- For 10 s, each side sends a probe packet every 100 ms from the **shared** QUIC UDP socket to each of the peer's candidates.
- Probe packet: `0x00 || "YTP1" || nonce(8)`. The first byte is `0x00` (QUIC bit `0x40` is cleared), so quic-go hands the packet to `Transport.ReadNonQUICPacket` rather than to the QUIC stack.
- The side with the smaller public key (byte comparison) is the **client**. 200 ms after hole punching starts, the client calls `CallPeer("quic://<candidate>?key=<hex B>")` in parallel for each candidate; the first successful link wins. The other side only sends probe packets; its QUIC listener accepts the connection the usual way.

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
    A->>B: CallPeer quic://candidate?key=B (all candidates in parallel)
    B-->>A: QUIC accepted by the listener: first link wins
```

**Limits.**
- At most one hole punching attempt with a given node at a time, and no more often than one attempt per 2 min per pair (backing off up to 30 min on repeated failures).
- Failure is normal: traffic goes via relaying through the network.

## 6.7. Manifest push before linking

A node that holds a newer manifest than the network (typically a node that has just joined by an invite, docs/usage.md) delivers it itself, so adding a node needs no `net publish` (task 6.20; section 15, item 73). A link cannot be used for this: members reject the new key in `KeyFilter`, and a link would make the stranger part of ironwood routing. The push therefore runs on a separate short connection that never becomes a link.

**Transport.** The same `quic` and `tls` listeners and ports, with the ALPN protocol `yggtail-manifest-v1` instead of the link protocol (section 11, item 12). It passes through SNI passthrough proxies unchanged (package node).

**Exchange.**
1. The client opens a TLS or QUIC connection with ALPN `yggtail-manifest-v1` and checks that the server's certificate is self-signed with the expected node key (the upstream certificate is generated from the node key, so the TLS handshake proves key possession).
2. The client sends `len(u32 BE) || envelope`, the raw manifest envelope (section 5.2), at most 60 KiB.
3. The server answers one byte and closes: `0` accepted, `1` not newer (its serial is ≥), `2` rejected (signature, id, schema, size).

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
- The envelope is verified and accepted exactly like `ManifestData` (package trust): signed by a currently trusted root key, matching id, higher serial. The signature is checked before the payload is parsed.
- An accepted manifest is applied and announced by gossip (`ManifestHave`) as usual; the pusher's key, now a member, can link.
- A rejected envelope goes to the rejected cache (section 6.2). It is never recorded as a missed rotation: the sender is not a member (package trust, finding L6).
- Limits: read timeout 10 s, at most 4 concurrent pushes, at most one push per source IP per 10 s; excess connections are closed without reading.
- Nothing else is accepted or answered on this protocol. The server reveals only the one-byte verdict.

**Client rules.**
- A node pushes only while it has no links, and only to a destination whose key it knows and which is a member of its own manifest: a bootstrap hint with `?key=` or an endpoint from an endpoint record. An unpinned hint never gets a push, because the manifest lists the members and would leak to whoever holds the address.
- Before dialing such a destination, the node pushes its current manifest once per (destination key, serial); then it dials as usual (package linkmgr). A verdict `0` or `1` is logged at `debug`, `2` at `warn`.
- A push failure (timeout, wrong certificate key, verdict `2`) does not block dialing.

**Effect.** The node that joins with an invite carries the manifest that contains it into the network. `net publish` remains for changes that no joining node carries: removals and edits of ACL, tags, domains or DNS. It uses the same push from the admin machine (see "Admin push" below). A newer manifest still spreads through gossip in all cases.

**Admin push** (`net publish`, task 6.21). The admin machine is a push client without being a node: it pushes `network.signed` to each URI with `?key=` from `bootstrap` in `admin.hjson` (or from `--to`), checks the server certificate key against the pinned key, and uses a fresh ephemeral TLS key of its own (the server does not care who pushes). Unpinned URIs are skipped with a warning. Destinations are tried in parallel, at most 8 at a time, 10 s each.
