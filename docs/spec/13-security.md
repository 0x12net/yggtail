# 13. Security invariants

1. A node never establishes a link with, accepts packets from, or processes ext messages (except `0x01–0x03` in `pending` and `ManifestGet` from a just-removed node for 10 s, package node) from a key that is not in the accepted manifest. The only input taken from a non-member before linking is one manifest envelope over the push protocol (section 6.7), accepted solely by the rules of package trust.
2. A manifest is accepted only if signed by a key the node trusts at the time of acceptance, with a matching id and a higher serial.
3. Private keys (node, root, from invites) never end up in logs, the admin API or `--json` output. Key files have permissions `0600`, state directories `0700`. Reading a key with permissions wider than `0600` produces a warning.
4. Secrets (MAC, AEAD) are compared only in constant time (provided by the libraries; there are no manual `bytes.Equal` comparisons of secrets).
5. All input data from the network is size-limited (sections 5 and 6) before JSON parsing.
6. With `firewall: "nftables"`, the node raises tun only after installing its table: at startup the "deny-all" table is installed first, and if installing it fails the node does not start; if applying the manifest ACL or revoking conntrack fails, tun is closed even if the fallback table cannot be installed; on shutdown tun is brought down before the table is removed. When an external writer removes the table, the node closes tun on detection and verifies the restored policy before reopening it (section 15 item 111).
7. No outgoing link is ever established to addresses forbidden by `PeerFilter` and the endpoints filter: the overlay prefixes of every yggtail network on the machine, `200::/7` (section 15, item 106), loopback, unspecified and multicast addresses, and link-local addresses except interface-bound dials (multicast beacons), checked after name resolution.
8. There are no plugins, no code execution and no regular expressions from the manifest.
9. Timeouts on everything network-related: handshake 10 s, ext request 10 s, DNS upstream 2 s.
10. Threat model (owner's decision, 2026-12-05): root keys are trusted and are assumed not to leak; protecting `root.key` is the admin's responsibility. Attacks that require a root key are out of scope. Everything else (non-members on the network or LAN, a malicious member, local users on a node) is in scope.
11. A link is established only after the peer proves possession of its key with a signature over fresh nonces from both sides, bound to the TLS channel where the node terminates TLS (section 11, item 10). A replayed handshake never yields a link.
12. A node that is not `active` and has a stored manifest links with and answers `ManifestGet` only for member keys of that manifest.
13. Ext messages from keys rejected by `KeyFilter` are dropped before any per-key state or goroutine is created; ext handling runs in a bounded pool.
14. Invites are always encrypted with a passphrase; neither a private key nor the manifest travels in a plaintext invite.
15. The DNS resolver never answers queries from other machines (package dns), with or without nftables; it is not an open resolver.
16. Traffic from tun is accepted only for the node's own address and subnet (package acl); other addresses of the machine are never reachable through the network, even from allowed sources. From stage 7 (task 7.1), the node address is reachable only through tun and `lo`, never from another interface.
17. A node pushes its manifest only to a destination that proves, in the TLS handshake, the member key it expects (section 6.7).
18. Only `quic` and `tls` are accepted anywhere an address enters the node: the config (`listen`, `advertise`), `--bootstrap`, `connect`, invites and endpoint records.
19. A node that is not `active` accepts no inbound links, keeps tun down and keeps the deny-all table.
20. A key removed from the manifest is refused new links at once; its existing links are closed when the 10 s grace ends (section 15, item 29).
21. ipv6rwc maps destination addresses and subnets to keys only through the manifest, never by partial key; a packet to an address inside the network prefix that the manifest does not map is dropped.
22. At most 4 inbound links per key, on all listeners together.
23. A node does not start when the network prefix or a part of it is already routed through another interface.
24. Only a member of the current manifest can create the missed rotation record, and never through a manifest push, so a stranger cannot prompt a `trust reset`.
25. UPnP and NAT-PMP answers count only when they come from the default-route gateway and carry a public unicast external IP; a mapping is published only after a member observed that IP.
26. Every linkmgr dial to a member endpoint is pinned to the member's key (`?key=`).
27. A `tls` observed address is used only when two observers with different IPs report it (section 6.5).
28. After every ACL change, flows the new policy denies are revoked, and a new TCP connection without SYN is never accepted on tun or sent towards it.
29. Names under `base_domain` and reverse lookups inside `fd<id>::/32` are always answered locally and never forwarded upstream.
30. The admin API is reachable only by root and the `yggtail` group: `/run/yggtail` `0750`, socket `0660` (`0600` without the group), no TCP listener. Through it the group can read the node's state, add and forget bootstrap hints under the instance policy (`connect`, invariant 18) and hand over manifests that a trusted root signed; it cannot change membership, the ACL, keys or dials otherwise (the upstream `addPeer` and `removePeer` are not offered, section 15 item 109).

Overlay TLS and QUIC connections, including manifest push and publish, require TLS 1.3 and X25519MLKEM768 to protect captured link traffic against later decryption.

Hybrid endpoint sessions (section 6.8) check membership before creating per-peer state or scheduling expensive cryptographic work and again before accepting work results or delivering application data. Pending and removal grace authorize only their respective manifest exchanges over authenticated neighboring links. Router announcements remain independent of manifest membership.

For inline-key identities the router bounds signed frames, signing and verification work, and nonmember routing entries per authenticated neighbor. A neighbor may exhaust its own budget; other neighbors retain their allocations. Messages relayed for remote nodes never spend the budget of the relay's own tree messages.

Yggtail fixes the ML-DSA-65 identity suite and hybrid endpoint session protocol at construction. Root and node signature verification binds the SHA-256 ID to the full public key and the message context. Neighbor TLS/QUIC and manifest push require X25519MLKEM768. Endpoint session setup and rekey authenticate both peers and combine fresh X25519 and ML-KEM shared secrets with the transcript. Traffic keys are endpoint-local; a relay never derives them. Sequence allocation, replay windows, hard limits, admission checks and key expiry follow section 6.8.

A routing link uses an inline key only after its SHA-256 matches the signer ID. An unknown reference closes the link. Both inline and referenced signatures require verification in the original message context.
