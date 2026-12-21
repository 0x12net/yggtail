# 13. Security invariants

1. A node never establishes a link with, accepts packets from, or processes
   ext messages (except `0x01–0x03` in `pending` and `ManifestGet` from a
   just-removed node for 10 s, package node) from a key that is not in the
   accepted manifest. The only input taken from a non-member before linking is
   one manifest envelope over the push protocol (section 6.7), accepted solely
   by the rules of package trust.
2. A manifest is accepted only if signed by a key the node trusts at the time
   of acceptance, with a matching id and a serial higher than the accepted
   one: the stored manifest's and the rollback floor in `trust.json`, which
   survives an unreadable stored manifest. At an equal serial only an envelope
   of the floor's own signed payload is taken again, and only with a signature
   of a currently trusted root: it restores the manifest the node committed,
   whatever other signature entries its envelope carries (section 15 item
   120).
3. Private keys (node, root, from invites) never end up in logs, the admin API
   or `--json` output. Key files have permissions `0600`, state directories
   `0700`. Reading a key with permissions wider than `0600` produces a
   warning.
4. Secrets (MAC, AEAD) are compared only in constant time (provided by the
   libraries; there are no manual `bytes.Equal` comparisons of secrets).
5. All input data from the network is size-limited (sections 5 and 6) before
   JSON parsing.
6. With `firewall: "nftables"`, the node raises tun only after installing its
   table: at startup the "deny-all" table is installed first, and if
   installing it fails the node does not start; if applying the manifest ACL
   or revoking conntrack fails, tun is closed even if the fallback table
   cannot be installed; on shutdown tun is brought down before the table is
   removed. When an external writer removes the table, the node closes tun on
   detection and verifies the restored policy before reopening it (section 15
   item 111).
7. No outgoing link is ever established to addresses forbidden by `PeerFilter`
   and the endpoints filter: the overlay prefixes of every yggtail network on
   the machine, `200::/7` (section 15, item 106), loopback, unspecified and
   multicast addresses, and link-local addresses except interface-bound dials
   (multicast beacons), checked after name resolution.
8. There are no plugins, no code execution and no regular expressions from the
   manifest.
9. Timeouts on everything network-related: an inbound connection has 10 s from
   admission for the TLS or QUIC handshake, metadata and link proof together
   (section 11 item 14); ext request 10 s, DNS upstream 2 s.
10. Threat model (owner's decisions, 2026-12-05 and 2026-12-19): root keys are
    trusted and are assumed not to leak; protecting `root.key` is the admin's
    responsibility. Attacks that require a root key are out of scope. Against
    everyone else (non-members on the network or LAN, a malicious member,
    local users on a node) the node protects confidentiality, the ACL,
    membership and addresses. Against non-members and LAN hosts it also
    protects availability. A member that spends other members' resources
    (bandwidth, signature work, dial or session slots) is answered by removing
    it from the manifest; the node guarantees only that the removing manifest
    still arrives: `net publish` to the node itself uses a push connection of
    its own (section 6.7), and a link's flood never stalls the node's actors,
    so the flooding link is closed at once (section 15 item 133).
11. A link is established only after the peer proves possession of its key
    with a signature over fresh nonces from both sides, bound to the TLS
    channel where the node terminates TLS (section 11, item 10). A replayed
    handshake never yields a link. A listener signs its proof only after the
    dialer's proof verified and its key passed `KeyFilter`, so a stranger
    cannot test whether a key it does not own is a member.
12. A node that is not `active` and has a stored manifest links with and
    answers `ManifestGet` only for member keys of that manifest.
13. Ext messages from keys rejected by `KeyFilter` are dropped before any
    per-key state or goroutine is created; ext handling runs in a bounded
    pool.
14. Invites are always encrypted with a passphrase; neither a private key nor
    the manifest travels in a plaintext invite.
15. The DNS resolver never answers queries from other machines (package dns),
    with or without nftables; it is not an open resolver.
16. Traffic from tun is accepted only for the node's own address and subnet
    (package acl); other addresses of the machine are never reachable through
    the network, even from allowed sources. From stage 7 (task 7.1), the node
    address is reachable only through tun and `lo`, never from another
    interface. Towards the network the same holds for sources: a packet
    forwarded into tun must come from an interface listed in
    `subnet.interfaces` (none by default) and have a source inside the node
    subnet, so no LAN host or container speaks as the node (task 18.13), and
    no neighbor on another interface, such as a subnet router's uplink, speaks
    as its subnet (task 23.11, D-26). Forwarding out of tun goes only to those
    interfaces; with none listed nothing is forwarded either way. The whole
    network prefix `fd<id>::/32` except the node subnet is pinned to tun and
    `lo` (task 23.1, D-17): a packet with such a source from another interface
    is dropped in input and forward, and a packet to such a destination that
    would leave through another interface is dropped in output and forward, so
    no LAN host speaks as a member and no route (a Router Advertisement, a
    manual route) carries the node's traffic to a member into the LAN.
17. A node pushes its manifest only to a destination that proves, in the TLS
    handshake, the member key it expects (section 6.7).
18. Only `quic` and `tls` are accepted anywhere an address enters the node:
    the config (`listen`, `advertise`), `--bootstrap`, `connect`, invites and
    endpoint records.
19. A node that is not `active` accepts no inbound links and keeps the
    deny-all table; its packets are gated at once when it leaves `active`, and
    the service worker closes its tun within 10 s, after a pass in progress
    (section 15 item 132; owner's decision, 2026-12-19).
20. A key removed from the manifest is refused new links at once; its existing
    links are closed when the 10 s grace ends (section 15, item 29).
21. ipv6rwc maps destination addresses and subnets to keys only through the
    manifest, never by partial key; a packet to an address inside the network
    prefix that the manifest does not map is dropped.
22. At most 4 inbound links per key, on all listeners together.
23. A node does not start when the network prefix or a part of it is already
    routed through another interface, except the node subnet on a subnet
    router (`subnet.interfaces`). While it runs, the prefix is routed to tun
    in a routing table of the instance that an `ip -6 rule` selects ahead of
    `main` (task 23.2, D-17), so a route that appears in `main` later (a
    Router Advertisement, a manual route) does not move mesh traffic; the node
    logs it as a warning.
24. Only a member of the current manifest can create the missed rotation
    record, and never through a manifest push, so a stranger cannot prompt a
    `trust reset`.
25. UPnP and NAT-PMP answers count only when they come from the default-route
    gateway and carry a public unicast external IP; UPnP HTTP requests go to
    that gateway only, without redirects; a mapping is published only after a
    member observed that IP.
26. Every linkmgr dial to a member endpoint is pinned to the member's key
    (`?key=`).
27. An observed address (`tls` or `quic`) enters the signed endpoint record,
    and the NAT type is set, only on views of at least two members with
    different keys and different IPs; views are counted per member, never per
    source IP (section 6.5). A punch candidate may rest on one member's view:
    it goes only to members over the session and is filtered by the receiver
    (section 6.6).
28. After every ACL change, flows the new policy denies are revoked, and a new
    TCP connection without SYN is never accepted on tun or sent towards it.
29. Names under `base_domain` and reverse lookups inside `fd<id>::/32` are
    always answered locally and never forwarded upstream.
30. The admin API is reachable only by root and the `yggtail` group:
    `/run/yggtail` `0750`, socket `0660` (`0600` without the group), no TCP
    listener. Through it the group can read the node's state, add and forget
    bootstrap hints under the instance policy (`connect`, invariant 18) and
    hand over manifests that a trusted root signed; it cannot change
    membership, the ACL, keys or dials otherwise (the upstream `addPeer` and
    `removePeer` are not offered, section 15 item 109).

Overlay TLS and QUIC connections, including manifest push and publish, require
TLS 1.3 and X25519MLKEM768 to protect captured link traffic against later
decryption.

Hybrid endpoint sessions (section 6.8) check membership before creating
per-peer state or scheduling expensive cryptographic work and again before
accepting work results or delivering application data. Pending and removal
grace authorize only their respective manifest exchanges over authenticated
neighboring links. Router announcements remain independent of manifest
membership.

For inline-key identities the router bounds signed frames, signing and
verification work, and nonmember routing entries per authenticated neighbor. A
neighbor may exhaust its own budget; other neighbors retain their allocations.
Relayed path lookups and notifications have budgets of their own, separate
from the budget of the relay's own tree messages. Tree announcements are
charged to the delivering neighbor whatever node originated them, so a remote
node that floods announcements through an honest relay does spend that relay's
tree verification budget, and the relay's link reader waits for credit
together with the traffic frames behind it. These budgets bound the node's
work; they do not keep a member's traffic flowing against another member (item
10).

Yggtail fixes the ML-DSA-65 identity suite and hybrid endpoint session
protocol at construction. Root and node signature verification binds the
SHA-256 ID to the full public key and the message context. Neighbor TLS/QUIC
and manifest push require X25519MLKEM768. Endpoint session setup and rekey
authenticate both peers and combine fresh X25519 and ML-KEM shared secrets
with the transcript. Traffic keys are endpoint-local; a relay never derives
them. Sequence allocation, replay windows, hard limits, admission checks and
key expiry follow section 6.8.

A routing link uses an inline key only after its SHA-256 matches the signer
ID. An unknown reference closes the link. Both inline and referenced
signatures require verification in the original message context.
