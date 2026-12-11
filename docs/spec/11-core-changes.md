# 11. Changes to the yggdrasil-go core

Complete list. All changes are marked `// yggtail:`, each has a unit test.

1. **`KeyFilter`** (`src/core/options.go`, `src/core/link.go`).
   - New option `KeyFilter func(key ed25519.PublicKey, inbound bool) bool`, stored in an `atomic.Pointer`. There is a method `Core.SetKeyFilter(f)` that can be called on the fly.
   - The check is in `links.handler` after the handshake, **for all link types, including local** (next to the `AllowedPublicKeys` check in `links.handler`). Rejection closes the connection with the error "key not allowed".
   - Stage 6: option `MaxInboundPerKey` (yggtail: 4); an inbound link beyond the limit is closed after the handshake.
2. **QUIC on a shared UDP socket** (`src/core/link_quic.go`, `src/core/options.go`, `src/core/core.go`).
   - Option `SharedQUIC` (yggtail: on); without it, upstream behavior is unchanged.
   - `linkQUIC` holds a `quic.Transport` per listen address; listeners can appear and disappear independently, and a stopped listener releases its transport and UDP socket.
   - `listen` uses `Transport.Listen`.
   - `dial` uses `Transport.Dial` of the transport of the matching family (without a transport — as now, `quic.DialAddr`).
   - New methods `Core.QUICTransports()` — for natt access to `WriteTo` and `ReadNonQUICPacket`.
   - Option `QUICLiveness{KeepAlive, IdleTimeout}` (upstream default 20 s / 1 min; yggtail: 1 s / 4 s) so that dead standby links between relays are detected without application traffic (block 4, relay failover timing).
   - **Link ownership** (`src/core/link.go`). With shared sockets an inbound and an outbound connection can have the same remote URI. Inbound links are tracked by receiving listener and remote URI, outbound links by the configured dial; removing a dial or rejecting a duplicate never closes another live link.
   - The default logger is initialized before listeners and dials start (data race fix).
3. **Ext messages** (`src/core/types.go`, `src/core/proto.go`, `src/core/api.go`).
   - `typeProtoExt = 0x80`.
   - `Core.SetExtHandler(func(from ed25519.PublicKey, subtype byte, body []byte))` and `Core.SendExt(to ed25519.PublicKey, subtype byte, body []byte) error`.
   - The handler is called outside the core actor (in a separate goroutine or via a channel) so as not to block routing.
   - Stage 6: `receiveExt` calls the option `ExtFilter func(key, subtype) bool` (falling back to `KeyFilter`) before the rate-limit map, because the `pending` and grace exceptions of package node depend on the subtype; handlers run in a fixed worker pool with a bounded queue instead of one goroutine per message (section 6.1).
4. **ipv6rwc** (`src/ipv6rwc/ipv6rwc.go`).
   - `SetKeyResolver(func(addr address.Address) (ed25519.PublicKey, bool))` and `SetSubnetResolver(func(s address.Subnet) (ed25519.PublicKey, bool))`. If the resolver returned a key, the packet is sent directly to that key without `sendKeyLookup`. If the address is within the network prefix but the resolver did not find a key, the packet is dropped.
   - `SetSourceFilter(func(key ed25519.PublicKey) bool)`: incoming packets from keys that do not pass the filter are dropped (`keyStore.readPC`, next to the source address check).
5. **Closing links by key** (`src/core/api.go`, `src/core/link.go`): `Core.CloseLinksTo(key ed25519.PublicKey)` closes all links with this key (of any type).
6. **Peer address** (`src/core/api.go`): `PeerInfo.RemoteAddr string` — `conn.RemoteAddr().String()` of the link; `PeerInfo.LocalAddr string` — the local socket of the link; `PeerInfo.LinkID string` — the QUIC exporter ID used by observed-address reports (section 6.5), empty for `tls`.
7. **Address scheme** (`src/address/`; stage 6 replaces the stage 1 `SetPrefix` with scheme v2, section 5.8).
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
9. **`PeerFilter`** — an upstream mechanism; only its value in `cmd/yggtail` changes (package node). Stage 6: link-local and `169.254.0.0/16` are also forbidden after name resolution; core applies the filter to resolved addresses in `findSuitableIP`, which now receives the dial interface so that interface-bound link-local dials (multicast beacons) still pass (`src/core/yggtail_peerfilter.go`, task 6.9).
10. **Authenticated link handshake** (stage 6, `src/core/version.go`, `src/core/link.go`, `src/core/link_*.go`). Option `AuthenticatedHandshake`; without it, upstream behavior is unchanged.
   - Metadata gains a field `metaNonce` (32 random bytes, wire id `0x7974`, away from upstream ids). With the option, a peer without it is rejected, and the node announces minor version `ProtocolVersionMinor | 0x8000`, so builds without item 10 fail the version check before any proof is exchanged.
   - After both metadata blocks are exchanged, each side sends `proof = Sign(priv, "yggtail-link-v1" || 0x00 || role || binding || nonce_dialer || nonce_listener || key_dialer || key_listener)`, `role` = 0 for the dialer and 1 for the listener, and verifies the peer's proof with the peer's key and opposite role.
   - `binding` (32 bytes): `ExportKeyingMaterial("EXPORTER-yggtail-link-v1", nil, 32)` for `tls` and `quic`; 32 zero bytes for upstream transports without TLS (`unix`, `ws`, `tcp`), which yggtail does not use.
   - Pinned keys (`?key=`) and `KeyFilter` are checked against the authenticated key. The handshake stays within the 10 s timeout.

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
       par proofs
           D->>L: Sign(dialer key, "yggtail-link-v1", 0, role 0, binding, nonces, keys)
       and
           L->>D: Sign(listener key, "yggtail-link-v1", 0, role 1, binding, nonces, keys)
       end
       Note over D,L: each verifies the peer's proof under the opposite role
       Note over D: pinned ?key= checked against the proven key
       Note over D,L: KeyFilter on the proven key, then the inbound limit per key
   ```

11. **Admin socket** (`src/admin/admin.go`).
   - `NewOnListener(core, log, listener, register)` serves a caller-owned listener (the permission-checked unix socket of the admin API (package node)) and registers all handlers before the first request is accepted.
   - It does not offer the upstream `addPeer` and `removePeer` handlers (audit finding I4, section 15 item 109): the instance adds and forgets dials only through `connect` under its own policy. `New` (upstream daemon) keeps both.
12. **Manifest push protocol on link listeners** (option `ManifestPush`; `src/core/yggtail_push.go` with call sites in `link.go`, `link_tls.go`, `link_quic.go`, `tls.go`, `options.go`, `core.go`; stage 6, task 6.20).
   - The `tls` and `quic` listeners also offer the ALPN protocol `yggtail-manifest-v1`. A connection that negotiates it never enters the link handshake or ironwood; it is handed to `Core.SetManifestPushHandler(func(c net.Conn, remote net.Addr))` (for QUIC, the first bidirectional stream). Without a handler, such connections are closed; without the option, upstream behavior is unchanged.
   - `Core.PushManifest(ctx, u *url.URL, key ed25519.PublicKey, envelope []byte) (byte, error)` dials the URI with this ALPN (through the shared QUIC transport for `quic`), checks the server certificate key and performs the exchange of section 6.7.
13. **Debug protocol closed** (`src/core/proto.go`; audit finding I5). With a `KeyFilter` (every yggtail instance) `handleProto` drops `typeProtoDebug` packets: a node neither answers `getSelf`, `getPeers` and `getTree` requests nor accepts answers, so a member cannot read the links of other nodes that are not tree edges or their routing entries. The spanning tree itself stays known to every member (section 15 item 110). The admin handlers `debug_remote*` stay registered and time out. Without the option, upstream behavior is unchanged.
14. **Incoming listener recovery and admission** (`AuthenticatedHandshake`, `src/core/yggtail_listener.go`, call sites in `link.go` and `link_quic.go`).
   - Each node admits up to 32 pending connections across its TLS and QUIC listeners. TLS reserves a slot on accept, QUIC before the transport allocates a server connection. The slot covers the first QUIC stream, link proof and membership checks or the entire manifest push. Failed and completed handshakes release their slots. Authenticated links retain their per-key limit.
   - Transient accept errors retry on the existing socket. A terminal error closes the failed socket and rebinds the original numeric address, IPv6 zone and selected port, preserving multicast advertisements and shared QUIC dial ports. Consecutive failures back off from 25 ms to 5 s. Listener cancellation interrupts the retry loop.

## Ironwood

Core imports the local Ironwood fork. The peer actor atomically publishes its latency estimate for concurrent debug snapshots (D-01).

Authenticated overlay links and manifest push listeners restrict the TLS config to X25519MLKEM768. Node and admin push clients apply the same policy.

Core and Ironwood select a node identity at construction. Routing uses 32-byte IDs. A suite fixes ID derivation and validation, inline key and signature lengths, and verification for each message context. The signing key stays with the node identity. A tree response proves the parent role, a tree announcement also proves the child role, and a path notification proves its source. For suites with hash IDs the link encodes each proof as described below. The Ed25519 upstream encoding omits the inline key and retains the original signature preimages. Overlay metadata and the channel-bound link proof use the selected identity. Push verifies the pinned ID derived from the certificate public key. The upstream encrypted session still requires the Ed25519 certificate identity.

The daemon selects the hybrid session constructor with `core.SessionPolicy`. The adapter owns endpoint queues and deadlines while the upstream packet router remains independent of session membership. Core classifies extension and TUN traffic before consulting the node's session policy; pending and grace traffic requires an authenticated neighbor.

On ML-DSA routing links a proof is either `00 || public_key[1952] || signature[3309]` or `01 || signature[3309]` (hexadecimal tags). All surrounding fields keep their order. A signature response uses the authenticated sender ID. An announcement uses its parent ID for the first proof and its child ID for the second. A path notification uses its source ID. Signature contexts and signed bytes are independent of the encoding.

In the fork, `network/peers.go` wraps the frame reader and writer, `network/router.go` and `network/pathfinder.go` supply signer IDs to the proof decoder, and `core/yggtail_handshake.go` selects the link minor version. Each connection starts with empty sent and received tables. The writer uses references to IDs already written in this direction or introduced earlier in the same frame. It commits new IDs in proof order after writing a frame successfully. The reader checks each inline key against the signer ID and records it before waiting for work credit, verifying the signature or applying route policy. Unknown tags, truncated proofs, hash mismatches and absent references close the connection. Each table holds the first 1,024 distinct IDs without eviction. Further keys travel inline on every occurrence. Parallel and replacement links start independently, with immutable received key material shared across tables. Ed25519 keeps its original 64-byte proof without a tag.

The inline-key routing suite caps signed routing frame sizes by the suite's key and signature lengths and bounds paths to 1024 hops. Parallel links of an authenticated neighbor share its budgets, retained through short reconnects: signing (64/s, burst 128) and verification (256/s, burst 1024) for tree messages, and separate ones for path lookups and notifications it relays (signing 64/s, burst 128; verification 128/s, burst 256), so a remote node cannot use up the tree budget of an honest relay. A tree message over budget waits in the link reader instead of being dropped, because its sender does not repeat it; path messages over budget are dropped. The optional routing membership callback charges unknown routing entries to the announcing neighbor (256 entries by default), preserving independent allowances and retaining equivalent announcements supported by other neighbors. Entries of a disconnected neighbor stay until the router timeout and keep counting against its ID; all nonmember routes without a connected source share one more allowance of the same size. Signed announcements compare their verified content independently of the signature bytes, and for equal sequence, parent and nonce the lower port wins, so two versions signed by one node settle.

The ML-DSA-65 overlay metadata body is 5,350 bytes (89 fixed metadata, 1,952 public key and 3,309 signature), plus six bytes of framing. Its signing context is `yggtail-link-metadata-v2`. The ML-DSA-65 overlay uses self-signed node certificates, a distinct authenticated link minor version (upstream minor OR 0xD000, currently 0xD005), and ML-DSA link proof context and TLS exporter label `yggtail-link-v2` and `EXPORTER-yggtail-link-v2`. Core checks that the certificate, identity and routing ID agree. Overlay addresses derive from the full node ID via scheme v2; upstream Ed25519 addressing remains unchanged. Existing Core byte-slice public-key APIs carry 32-byte routing IDs in the overlay.
