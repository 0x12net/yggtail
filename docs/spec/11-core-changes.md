# 11. Changes to the yggdrasil-go core

Complete list. Every changed upstream file carries `// yggtail: <reason>`
markers at the call sites (`scripts/lint.py` checks at least one per file);
the logic is in `yggtail_*.go` files and `src/yt`. Each item has a unit test.

1. **`KeyFilter`** (`src/core/options.go`, `src/core/link.go`).
   - New option `KeyFilter func(key ed25519.PublicKey, inbound bool) bool`,
     stored in an `atomic.Pointer`. There is a method `Core.SetKeyFilter(f)`
     that can be called on the fly.
   - The check is in `links.handler` after the handshake, **for all link
     types, including local** (next to the `AllowedPublicKeys` check in
     `links.handler`). Rejection closes the connection with the error "key not
     allowed".
   - With `AuthenticatedHandshake` the filter also runs before this side signs
     its link proof (`authenticate`, `src/core/yggtail_handshake.go`), so a
     key the filter refuses costs no proof signature: outbound on the key the
     listener claims, inbound on the key the dialer has just proven. The
     outbound check runs on a claim, so the filter must be a pure function of
     the key and direction, free of side effects. The check in `links.handler`
     stays. An inbound claim of the node's own key is refused there too; an
     outbound one is left to the proof, because `ErrLinkToSelf` ends
     redialing.
   - No membership oracle inbound (task 19.5, section 15 item 129): the
     listener verifies the dialer's proof before the filter and before it
     signs, so a claim without a valid proof, of a member's key or any other,
     ends with the same error, the same work and no bytes after the listener's
     metadata. A stranger proving its own key learns only that its own key is
     refused. Outbound, the dialer's filter runs after the channel binding
     checked the listener's TLS certificate against the claimed key, so with
     inline identities (all of yggtail) a listener learns nothing about keys
     it does not own either. With ed25519 identities, which yggtail does not
     use, a listener that a member dials can still test a claimed key (proof
     sent versus closed).
   - Stage 6: option `MaxInboundPerKey` (yggtail: 4); an inbound link beyond
     the limit is closed after the handshake.
2. **QUIC on a shared UDP socket** (`src/core/link_quic.go`,
   `src/core/options.go`, `src/core/core.go`).
   - Option `SharedQUIC` (yggtail: on); without it, upstream behavior is
     unchanged.
   - `linkQUIC` holds a `quic.Transport` per listen address; listeners can
     appear and disappear independently, and a stopped listener releases its
     transport and UDP socket.
   - `listen` uses `Transport.Listen`.
   - `dial` uses `Transport.Dial` of the transport of the matching family
     (without a transport — as now, `quic.DialAddr`).
   - With `AuthenticatedHandshake` a QUIC listener uses a `quic.Transport`
     even without `SharedQUIC`, because admission (item 14) hooks into the
     transport.
   - New methods `Core.QUICTransports()` — for natt access to `WriteTo` and
     `ReadNonQUICPacket`.
   - Option `QUICLiveness{KeepAlive, IdleTimeout}` (upstream default 20 s / 1
     min; yggtail: 1 s / 4 s) so that dead standby links between relays are
     detected without application traffic (block 4, relay failover timing).
   - **Link ownership** (`src/core/link.go`). With shared sockets an inbound
     and an outbound connection can have the same remote URI. Inbound links
     are tracked by receiving listener and remote URI, outbound links by the
     configured dial; removing a dial or rejecting a duplicate never closes
     another live link.
   - `Core.Call(u, sintf) (CallID, error)`, `Core.RemoveCall(u, sintf, id)`
     and `Core.RemovePinnedCall(u, sintf)` (`src/core/yggtail_calls.go`; call
     sites in `link.go`: upstream's `links.add` becomes `links.addCall` with a
     call id, `add` stays as a wrapper with id 0, and each outbound entry
     stores its call id and its `?key=` pin set). Outbound entries are keyed
     by the transport URI and source interface without the query, so after a
     call fails another caller may link on the same URI, to another key or the
     same one; `RemovePeer` would close that link. `Call` dials once like
     `CallPeer` (which stays as upstream, without an id) and returns a
     process-unique id; `RemoveCall` removes only the entry with that id. With
     `ErrLinkAlreadyConfigured` (the URI already holds another caller's link)
     and every other error `Call` returns the zero id, which matches nothing:
     a caller that did not add a link cannot remove it. `RemovePinnedCall`
     removes the link of the call with the same pins as `u`, whoever added it,
     for a caller that closes the link to a key. Hole-punch probes and
     linkmgr's cancelled attempts remove their own calls by id; linkmgr closes
     a member's duplicate or idle link with `RemovePinnedCall`; nothing in
     `src/yt` calls `RemovePeer` (D-25, D-27).
   - The default logger is initialized before listeners and dials start (data
     race fix).
3. **Ext messages** (`src/core/types.go`, `src/core/proto.go`,
   `src/core/api.go`).
   - `typeProtoExt = 0x80`.
   - `Core.SetExtHandler(func(from ed25519.PublicKey, subtype byte, body []byte))`
     and
     `Core.SendExt(to ed25519.PublicKey, subtype byte, body []byte) error`.
   - The handler is called outside the core actor, in the worker pool below,
     so as not to block routing. Closing the core stops the pool (`_close`).
   - Stage 6: `receiveExt` calls the option
     `ExtFilter func(key, subtype) bool` (falling back to `KeyFilter`) before
     the rate-limit map, because the `pending` and grace exceptions of package
     node depend on the subtype; handlers run in a fixed worker pool with a
     bounded queue instead of one goroutine per message (section 6.1).
4. **ipv6rwc** (`src/ipv6rwc/ipv6rwc.go`).
   - `SetKeyResolver(func(addr address.Address) (ed25519.PublicKey, bool))`
     and
     `SetSubnetResolver(func(s address.Subnet) (ed25519.PublicKey, bool))`. If
     the resolver returned a key, the packet is sent directly to that key
     without `sendKeyLookup`. If the address is within the network prefix but
     the resolver did not find a key, the packet is dropped.
   - `SetSourceFilter(func(key ed25519.PublicKey) bool)`: incoming packets
     from keys that do not pass the filter are dropped (`keyStore.readPC`,
     next to the source address check).
   - `readPC` answers an oversized packet with a packet-too-big only after the
     destination and source address checks, so the ICMP never goes to a source
     the sender does not own.
   - With scheme v2 (item 7) `readPC` drops every packet while no source
     filter is set, the path-notification hook is not installed and routes
     come only from the manifest resolvers. `update` remembers the address and
     subnet derived from the keys of at most 256 recent senders
     (`yggtail_senders.go`): a memo of a hash for the source address check,
     asked only after the source filter and never used as a route.
5. **Closing links by key** (`src/core/api.go`, `src/core/link.go`):
   `Core.CloseLinksTo(key ed25519.PublicKey)` closes all links with this key
   (of any type).
6. **Peer address** (`src/core/api.go`): `PeerInfo.RemoteAddr string` —
   `conn.RemoteAddr().String()` of the link; `PeerInfo.LocalAddr string` — the
   local socket of the link; `PeerInfo.LinkID string` — the TLS exporter ID of
   a `tls` or `quic` link used by observed-address reports (section 6.5), set
   once in the link handler (`src/core/yggtail_observed.go`).
7. **Address scheme** (`src/address/`; stage 6 replaces the stage 1
   `SetPrefix` with scheme v2, section 5.8).
   - `SetNetwork(id [3]byte)` with a panic on a repeated call. It switches
     `AddrForKey`, `SubnetForKey`, `Address.IsValid`, `Subnet.IsValid` and
     `GetPrefix` to scheme v2; `GetPrefix` returns the 4-byte `fd<id>` and the
     prefix length is 32.
   - `Address.GetKey` / `Subnet.GetKey` (partial key lookup) are not supported
     in scheme v2: yggtail resolves addresses through the manifest (item 4),
     and a packet without a resolver match is dropped.
   - Pure functions `NetworkPrefix(id)`, `NodeAddr(id, key)`,
     `NodeSubnet(id, key)` for `src/yt/*`.
   - tun takes the prefix length from `address` instead of `8*len(prefix)-1`
     (`address.PrefixLength()`; the yggtail tun setup in `src/yt/node` uses it
     too).
   - With scheme v2 the ironwood bloom transform in `core` is the identity: v2
     addresses carry no key bits, so path lookups use full keys
     (`address.NetworkSet()`).
   - `resetNetworkForTest()` in `export_test.go`. Without `SetNetwork`,
     upstream behavior and tests are unchanged.
8. **Multicast** (`src/multicast/`).
   - An option that replaces beacon construction and verification with
     external functions:
     `BeaconCodec{Encode(port uint16) [][]byte; Decode(pkt []byte) (port uint16, ok bool)}`.
   - A group option (`GroupAddress`).
   - Beacon dial slots (source, zone, key, port) and budget in
     `yggtail_beacon_limit.go`; a shared dial budget and a reserve for pairs
     that had a link; `listen` calls `admit`, `linked` and `callFailed`
     (section 6.4, tasks 19.2, 23.3).
   - Option `InterfaceFilter func(name string) bool`, evaluated on every
     interface rescan (include/exclude globs, section 6.4).
   - The machine's own source addresses are collected on all interfaces,
     including excluded ones, to drop own beacons; per-interface listeners are
     released when discovery stops.
   - Without the options, upstream behavior is unchanged.
   - With a codec set, `CallPeer` is called without `key` and `password` in
     the URI.
   - Stage 6: `Decode` also returns the sender key and a dial decision;
     `CallPeer` gets `?key=<hex>` (section 6.4, beacon v2).
9. **`PeerFilter`** — an upstream mechanism; only its value in `cmd/yggtail`
   changes (package node). Stage 6: link-local and `169.254.0.0/16` are also
   forbidden after name resolution; core applies the filter to resolved
   addresses in `findSuitableIP`, which now receives the dial interface so
   that interface-bound link-local dials (multicast beacons) still pass
   (`src/core/yggtail_peerfilter.go`, task 6.9).
10. **Authenticated link handshake** (stage 6, `src/core/version.go`,
    `src/core/link.go`, `src/core/link_*.go`). Option
    `AuthenticatedHandshake`; without it, upstream behavior is unchanged.
   - Metadata gains a field `metaNonce` (32 random bytes, wire id `0x7974`,
     away from upstream ids). With the option, a peer without it is rejected,
     and the node announces minor version `ProtocolVersionMinor | 0x8000`, so
     builds without item 10 fail the version check before any proof is
     exchanged.
   - After both metadata blocks are exchanged, each side sends
     `proof = Sign(priv, "yggtail-link-v1" || 0x00 || role || binding || nonce_dialer || nonce_listener || key_dialer || key_listener)`,
     `role` = 0 for the dialer and 1 for the listener, and verifies the peer's
     proof with the peer's key and opposite role. The dialer sends its proof
     first; the listener reads and verifies it, applies `KeyFilter`, and only
     then signs and sends its own (task 19.5).
   - `binding` (32 bytes):
     `ExportKeyingMaterial("EXPORTER-yggtail-link-v1", nil, 32)` for `tls` and
     `quic`; 32 zero bytes for upstream transports without TLS (`unix`, `ws`,
     `tcp`), which yggtail does not use.
   - Pinned keys (`?key=`) and `KeyFilter` are checked against the
     authenticated key. An inbound handshake ends by the admission deadline of
     item 14 (10 s), an outbound one by the upstream 6 s.

   ```mermaid
   sequenceDiagram
       participant D as Dialer
       participant L as Listener
       Note over D,L: TLS or QUIC channel is up (binding = TLS exporter)
       par metadata
           D->>L: metadata (key, version | 0x8000, metaNonce)
       and
           L->>D: metadata (key, version | 0x8000, metaNonce)
       end
       Note over D,L: version check: a peer without item 10 fails here
       Note over D: KeyFilter on the listener's claimed key
       D->>L: Sign(dialer key, "yggtail-link-v1", 0, role 0, binding, nonces, keys)
       Note over L: verify the dialer's proof (role 0), then KeyFilter on it,<br/>either failing closes without a proof
       L->>D: Sign(listener key, "yggtail-link-v1", 0, role 1, binding, nonces, keys)
       Note over D: verify the listener's proof (role 1)
       Note over D: pinned ?key= checked against the proven key
       Note over D,L: KeyFilter on the proven key, then the inbound limit per key
   ```

11. **Admin socket** (`src/admin/admin.go`).
   - `NewOnListener(core, log, listener, register)` serves a caller-owned
     listener (the permission-checked unix socket of the admin API (package
     node)) and registers all handlers before the first request is accepted.
   - It does not offer the upstream `addPeer` and `removePeer` handlers (audit
     finding I4, section 15 item 109): the instance adds and forgets dials
     only through `connect` under its own policy. `New` (upstream daemon)
     keeps both.
12. **Manifest push protocol on link listeners** (option `ManifestPush`;
    `src/core/yggtail_push.go` with call sites in `link.go`, `link_tls.go`,
    `link_quic.go`, `tls.go`, `options.go`, `core.go`; stage 6, task 6.20).
   - The `tls` and `quic` listeners also offer the ALPN protocol
     `yggtail-manifest-v1`. A connection that negotiates it never enters the
     link handshake or ironwood; it is handed to
     `Core.SetManifestPushHandler(func(c net.Conn, remote net.Addr))` (for
     QUIC, the first bidirectional stream). Without a handler, such
     connections are closed; without the option, upstream behavior is
     unchanged.
   - `Core.PushManifest(ctx, u *url.URL, key ed25519.PublicKey, envelope []byte) (byte, error)`
     dials the URI with this ALPN (through the shared QUIC transport for
     `quic`), checks the server certificate key and performs the exchange of
     section 6.7.
13. **Debug protocol closed** (`src/core/proto.go`; audit finding I5). With a
    `KeyFilter` (every yggtail instance) `handleProto` drops `typeProtoDebug`
    packets: a node neither answers `getSelf`, `getPeers` and `getTree`
    requests nor accepts answers, so a member cannot read the links of other
    nodes that are not tree edges or their routing entries. The spanning tree
    itself stays known to every member (section 15 item 110). The admin
    handlers `debug_remote*` stay registered and time out. Without the option,
    upstream behavior is unchanged.
14. **Incoming listener recovery and admission** (`AuthenticatedHandshake`,
    `src/core/yggtail_listener.go`, call sites in `link.go` and
    `link_quic.go`).
   - Each node admits up to 32 pending connections across its TLS and QUIC
     listeners, at most 8 of them from one source (an IPv4 address or an IPv6
     /64; a link-local address, `fe80::/10` or `169.254.0.0/16`, is a source
     of its own together with its zone, the interface it came in on, because
     the hosts of one LAN share `fe80::/64` and one of them must not take the
     slots and bucket of every multicast peer; Go reports no zone for IPv4, so
     an IPv4 link-local source is its address). Each source also has a token
     bucket of admitted connections, burst 32, refill 2 per second: an honest
     node opens at most 4 links per key, several nodes behind one NAT
     reconnecting after a network change stay within the burst, and failed
     dials back off from 1 s per URI. The bucket table holds 1,024 sources;
     idle sources with a full bucket are dropped when it is full, and sources
     beyond it share one bucket. TLS reserves a slot on accept, QUIC before
     the transport allocates a server connection. The slot covers the first
     QUIC stream, link proof and membership checks or the entire manifest
     push. Failed and completed handshakes release their slots. Authenticated
     links retain their per-key limit.
   - Per-source limits narrow a flood, they do not stop it: a stranger with 4
     sources (4 IPv4 addresses or 4 IPv6 /64s) can hold all 32 pending slots
     for as long as it keeps them busy, and hosts that share one source
     (behind one CGNAT address, in one /64) share its 8 slots and its bucket,
     so one of them can keep its address-mates out. Established links are not
     affected.
   - The QUIC transports set `VerifySourceAddress` to always ask for a Retry
     (RFC 9000, section 8.1.2), and admission refuses a connection whose
     address is not validated, so a spoofed Initial costs no slot. A client
     that holds a token from an earlier connection (`NEW_TOKEN`) skips the
     extra round trip. quic-go issues that token to every client that
     completes the QUIC handshake, members or not, and accepts it again from
     the same IP address; the transports set `MaxTokenAge` to 2 minutes
     (quic-go's default is 24 hours), so a host that once held an address
     cannot spend that address's slots with spoofed Initials hours later. An
     older token is ignored and costs one Retry round trip. Retry goes back to
     the address the Initial came from, so punched QUIC dials keep working.
   - One deadline, 10 s from admission, covers the whole pre-authentication
     phase: TLS handshake, metadata and link proof, or the whole manifest push
     (a push handler that sets a later deadline is closed at it). The QUIC
     handshake ends by twice `HandshakeIdleTimeout` (5 s) from admission.
     Outbound handshakes keep the upstream 6 s.
   - Transient accept errors retry on the existing socket. A terminal error
     closes the failed socket and rebinds the original numeric address, IPv6
     zone and selected port, preserving multicast advertisements and shared
     QUIC dial ports. Consecutive failures back off from 25 ms to 5 s.
     Listener cancellation interrupts the retry loop.

15. **pprof only in debug builds** (`src/core/debug.go`; audit finding S-13).
    The upstream file starts an unauthenticated pprof server from package init
    when `PPROFLISTEN` is set. It carries the build constraint `debug`, so the
    daemon and the CLI ignore the variable; `go build -tags debug` restores
    the upstream behavior.
16. **Identity-dependent rules** (`src/core/yggtail_identity.go`, call sites
    in `link.go`, `api.go`, `core.go`; `src/config/yggtail_certificate.go`).
   - With an inline-key identity (the ML-DSA overlay) `listen` and dials
     refuse every scheme except `tls` and `quic` (`encryptedLinkScheme`).
   - With such an identity a `?key=` pin must be exactly 32 bytes of lowercase
     hexadecimal; anything else is `ErrLinkPinnedKeyInvalid`.
   - `Core.NodeID()` returns the 32-byte routing ID.
   - `config.NewIdentityCertificate` builds the self-signed node certificate
     of the overlay identity.
   - The core config has a per-instance name resolver override used only by
     tests (`lookupIP`, `findSuitableIP`).

## Ironwood

Core imports the local Ironwood fork. The peer actor atomically publishes its
latency estimate for concurrent debug snapshots (D-01).

Authenticated overlay links and manifest push listeners restrict the TLS
config to X25519MLKEM768. Node and admin push clients apply the same policy.

Core and Ironwood select a node identity at construction. Routing uses 32-byte
IDs. A suite fixes ID derivation and validation, inline key and signature
lengths, and verification for each message context. The signing key stays with
the node identity. Signing returns an error instead of an empty signature: the
link proof, the overlay metadata and the session handshake fail with it, and
Ironwood refuses at construction an identity that cannot sign its tree and
path contexts (section 15 item 175). A tree response proves the parent role, a
tree announcement also proves the child role, and a path notification proves
its source. For suites with hash IDs the link encodes each proof as described
below. The Ed25519 upstream encoding omits the inline key and retains the
original signature preimages. Overlay metadata and the channel-bound link
proof use the selected identity. Push verifies the pinned ID derived from the
certificate public key. The upstream encrypted session still requires the
Ed25519 certificate identity.

The daemon selects the hybrid session constructor with `core.SessionPolicy`.
The adapter owns endpoint queues and deadlines while the upstream packet
router remains independent of session membership. Core classifies extension
and TUN traffic before consulting the node's session policy; pending and grace
traffic requires an authenticated neighbor.

On ML-DSA routing links a proof is either
`00 || public_key[1952] || signature[3309]` or `01 || signature[3309]`
(hexadecimal tags). All surrounding fields keep their order. A signature
response uses the authenticated sender ID. An announcement uses its parent ID
for the first proof and its child ID for the second. A path notification uses
its source ID. Signature contexts and signed bytes are independent of the
encoding.

In the fork, `network/peers.go` wraps the frame reader and writer,
`network/router.go` and `network/pathfinder.go` supply signer IDs to the proof
decoder, and `core/yggtail_handshake.go` selects the link minor version. Each
connection starts with empty sent and received tables. The writer uses
references to IDs already written in this direction or introduced earlier in
the same frame. It commits new IDs in proof order after writing a frame
successfully. The reader checks each inline key against the signer ID and
records it before waiting for work credit, verifying the signature or applying
route policy. Unknown tags, truncated proofs, hash mismatches and absent
references close the connection. Each table holds the first 1,024 distinct IDs
without eviction. Further keys travel inline on every occurrence. Parallel and
replacement links start independently, with immutable received key material
shared across tables. Ed25519 keeps its original 64-byte proof without a tag.

The inline-key routing suite caps signed routing frame sizes by the suite's
key and signature lengths and bounds paths to 1024 hops. Parallel links of an
authenticated neighbor share its budgets, retained through short reconnects:
signing (64/s, burst 128) and verification (256/s, burst 1024) for tree
messages, and separate ones for path lookups and notifications it relays
(signing 64/s, burst 128; verification 128/s, burst 256), so path lookups and
notifications of a remote node cannot use up the tree budget of an honest
relay. Tree announcements are charged to the delivering neighbor whatever node
originated them (DEFECTS.md D-11). A tree message over budget waits in the
link reader instead of being dropped, because its sender does not repeat it;
path messages over budget are dropped. The optional routing membership
callback charges unknown routing entries to the announcing neighbor (256
entries by default), preserving independent allowances and retaining
equivalent announcements supported by other neighbors. Entries of a
disconnected neighbor stay until the router timeout and keep counting against
its ID; all nonmember routes without a connected source share one more
allowance of the same size. Signed announcements compare their verified
content independently of the signature bytes, and for equal sequence, parent
and nonce the lower port wins, so two versions signed by one node settle.

The ML-DSA-65 overlay metadata body is 5,350 bytes (89 fixed metadata, 1,952
public key and 3,309 signature), plus six bytes of framing. Its signing
context is `yggtail-link-metadata-v2`. The ML-DSA-65 overlay uses self-signed
node certificates, a distinct authenticated link minor version (upstream minor
OR 0xD000, currently 0xD005), and ML-DSA link proof context and TLS exporter
label `yggtail-link-v2` and `EXPORTER-yggtail-link-v2`. Core checks that the
certificate, identity and routing ID agree. Overlay addresses derive from the
full node ID via scheme v2; upstream Ed25519 addressing remains unchanged.
Existing Core byte-slice public-key APIs carry 32-byte routing IDs in the
overlay.
