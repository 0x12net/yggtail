// Package node owns the lifetime of a single yggtail instance: it wires the
// upstream core to the manifest and runs every yggtail subsystem around it.
// [Run] is the daemon of `yggtail run --id <id>`; it returns when the context
// ends or a subsystem fails fatally.
//
// # Components
//
// The node holds one membership view (built from the accepted manifest by
// setView and swapped atomically) and every filter reads that view without
// locks: core asks allowKey for each link (KeyFilter, multicast included),
// allowSession for hybrid session admission and traffic, allowExt for each ext
// message (ExtFilter) and peerAllowed for each dial
// address (PeerFilter); ipv6rwc resolves destination addresses and subnets
// through the same view and drops sources that are not members. Node identities
// use ML-DSA-65; links require hybrid TLS/QUIC and endpoint sessions use the
// hybrid protocol in spec 6.8. Routing membership only limits per-neighbor
// unknown-ID entries and does not gate routing announcements. Around core
// the node runs the trust store (package trust), manifest gossip and endpoint
// records (gossip.go, discovery.go), the manifest push server (push.go),
// NAT traversal (nat.go: UPnP, observed addresses, hole punching), linkmgr,
// multicast beacons, tun, the firewall (package acl), the resolver (package
// dns) and the admin API socket. A one-second tick drives gossip refresh,
// grace expiry, retries and the peer cache. Manifest gossip requests one
// bounded chunk reassembly per authenticated neighbor; missing chunks are
// retried within the original deadline and the full envelope hash is checked
// before passing it to trust. An endpoint record is signature-checked only
// when it is newer than the known one, and linkmgr is updated once per
// received message with interface prefixes cached for the scan interval, so
// replayed batches cost neither verifications nor netlink dumps under n.mu.
//
// # Locks and the service worker
//
// The fields of runtimeNode (node.go) are grouped by how goroutines share
// them: set once before any reader starts, lock-free (atomics, sync.Map,
// the push limiter), guarded by n.mu, and the service state under svcMu.
// n.mu guards the gossip, discovery, NAT, peer cache and admin state: the
// ext handlers, push acceptance, the tick and the admin handlers take it.
// It is never held while an external program runs. Firewall, tun and DNS
// (nft, conntrack, netlink, resolvectl) belong to the service worker, one
// goroutine under its own lock svcMu, which guards the firewall, the
// resolver, the service errors, the retry time and the installed views
// (field list in services.go). Under n.mu a manifest change only closes the
// packet gate, swaps the view (both under swapMu) and wakes the worker;
// requests made while a pass runs collapse into one pass over the latest
// view. The worker installs the policy of the view it read and reopens the
// gate only if that view is still current, so packets never pass under a
// view whose policy is not installed. The table watch and the 5 s drift poll
// also run on the worker. A hung nft therefore stalls only the worker:
// gossip, the admin API and the grace expiry of removed keys go on. The
// worker publishes a status snapshot after each pass, so getStatus does not
// wait for it either; aclShow waits for the pass in progress, never for
// n.mu.
//
// A pass (syncLocked) redoes only what changed or failed, one function per
// part: a reported tun fault (takeTunFault), the pending teardown
// (stopPending), the ACL when the view changed or it failed (syncACL), tun
// when it is missing (syncTun), then the gate reopens and DNS follows when
// the view changed or it failed (syncDNS). A DNS error (port 53 taken) is retried each minute without
// touching the firewall, the gate or conntrack. Whatever closes both closes
// DNS before tun: `resolvectl revert <tun>` needs the interface.
//
// # States
//
// A node is active when the accepted manifest lists its own key, and pending
// otherwise (no manifest yet, or excluded). Pending keeps tun down and the
// firewall at deny-all, refuses every inbound link and processes only manifest
// gossip: its only job is to obtain a manifest. With a stored manifest it
// dials and talks to member keys only (section 13, item 12), so an excluded
// node does not leak the member list to strangers; besides its hints it
// dials members whose cached record has a public endpoint, as persistent
// targets, so stale hints do not strand it (section 15 item 136). Without one (a fresh join
// after `trust reset --root`) it dials any key: it has nothing to leak and
// relies on pinned bootstrap keys against eclipse.
//
// Active links only with member keys other than its own, at most
// maxInboundPerKey inbound links per key. Becoming active applies the
// manifest ACL, brings tun up and starts DNS (on the service worker).
// A policy error closes tun until installation and revocation succeed. A tun
// device that fails while current (a read error, a write error of the
// dead-device class such as EBADFD after the interface was deleted, or
// maxTunWriteFailures failed writes in a row) is closed with DNS, its error
// shows as tun_error in status, and the one-minute service retry creates it
// again. After startup any failed tun start (a failed device, or tun closed
// by an ACL error) is retried, never fatal; only the first start during
// startup stops the node. Becoming pending (the node was removed) closes the
// packet gate and all links at once; the worker then detaches DNS, brings
// tun down and falls back to the deny-all table; the node then reconnects to
// members to learn of a later re-add.
//
// When a manifest removes another key, allowKey refuses new links with it at
// once, but existing links stay for a 10 s grace in which the removed node may
// still fetch the new manifest (ManifestGet is the only ext message taken from
// it). Without that it would never learn of its exclusion and would not move
// to pending. A newer manifest rejected because of an unknown signer is not a
// state; it is logged and shown in status as a missed rotation.
//
// # Startup and shutdown
//
// Run takes an exclusive lock on the state directory, loads the node key and
// the trust store (the stored manifest is not re-verified, section 15) and
// checks the id. The network id goes to address.SetNetwork before core exists,
// because core and ipv6rwc use the global address scheme. Conflicts that would
// change host state are refused before anything is touched: the network
// prefix routed on another interface, an invalid config, a tun name that
// belongs to an existing interface other than a tun (the deny-all table
// filters tun by name and would cut the machine off it; a tun left over from
// a crashed run is accepted). The deny-all table is
// installed before core and tun and a failure is fatal (section 13, item 6).
// Right after it comes the mesh routing (network.go): a routing table of the
// instance, selected by an `ip -6 rule to fd<id>::/32` ahead of main, routes
// the prefix to tun, keeps it unreachable while tun is down and, on a
// subnet router (subnet.interfaces), throws the node subnet back to main; a
// more specific route in main, such as one from a LAN host's Router
// Advertisement, then cannot take mesh traffic off tun
// (section 15, item 182). Every 10 s the service worker puts back a rule
// or route of that table another program deleted (systemd-networkd removes
// foreign rules) and repeats the route conflict check, which only logs.
// Then come core with its filters, the listeners, NAT, the ACL, tun when
// active and DNS, linkmgr, beacons, the ext handler and last the admin API,
// so the socket appears only when the node can answer. Run (run.go) is that
// list of steps: each step that holds something returns its stop function,
// which Run defers at once, so a failure at any step undoes exactly the
// steps before it.
//
// Shutdown runs the deferred steps in reverse: the service worker (after
// its pass in progress), the table monitor, admin API, linkmgr, NAT
// workers and port mappings, beacons, then DNS before tun (the system resolver
// configuration must not point at a vanished server), tun before the mesh
// routing and the table (section 13, item 6), core and its links, and the
// peer cache last. After a crash tun disappears with the process, the
// leftover table filters only the vanished interface, the leftover rule
// leads to an unreachable route, both are replaced at the next start, and
// port mappings expire with their lease.
//
// # Transports
//
// Only quic and tls are accepted anywhere (section 15, items 20, 21, 53):
// tcp and ws reveal the node key in a plaintext handshake, proxies would put
// a third party into the underlay path, and the link handshake binds to the
// TLS channel only where the node terminates TLS (section 11, item 10). A
// listen entry without a scheme expands to both quic and tls on the default
// port of the network (manifest.DefaultPort), and an empty list means "::".
// A dual-stack "::" falls back to 0.0.0.0 when the kernel keeps IPv6 sockets
// IPv6-only. QUIC shares one UDP socket per bind address with hole punching
// probes (section 11, item 2).
//
// To share port 443 with a web server, a reverse proxy routes tls by SNI
// without terminating it (SNI passthrough): TLS still ends on the node, so
// channel binding holds and nothing crosses the proxy in plaintext. The node
// advertises tls://<dns name>:443, since the dialer sends the URI host as SNI.
// QUIC is not proxied, and links through a proxy see the proxy as their
// remote address; observed-address reports from them are filtered by the
// rules of section 6.
//
// # Several instances
//
// Each instance is keyed by its network id: its config and state
// directories, admin socket, tun, nft table, default port, UPnP description
// and service name all carry the id, and its resolver listens on its own node
// address, so every instance can use port 53. The multicast port is shared
// (beacons of other networks fail decryption and are dropped), and so is
// /etc/resolv.conf, which only one instance may own. Every instance treats
// the prefixes of all networks on the machine as overlay addresses that
// PeerFilter refuses as underlay (package overlay, rescanned every minute),
// so one network is never tunnelled through another.
package node
