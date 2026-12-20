// Package dns is the node's resolver for the names in the current network
// manifest and its connection to the machine's DNS (dns.system).
//
// # Zones
//
// The resolver is authoritative for three zones: base_domain and the two
// reverse zones of the network prefix (see [ReverseZones]). It serves:
//
//   - <name>.<base_domain> for every node and the automatic wildcard
//     *.<name>.<base_domain>;
//   - the exact names and wildcards in each node's domains;
//   - PTR for every node address and subnet, pointing to
//     <name>.<base_domain>.
//
// A name is lowercased and its trailing dot dropped. An exact name matches
// only itself; a wildcard *.<suffix> matches names with at least one label
// below the suffix, never the suffix. Exact names are checked first, then
// wildcards, longest suffix first; the manifest validation guarantees the
// result is unambiguous (section 5.3). A matched name answers AAAA with the
// node address and NODATA for other types: subnet addresses are not
// published (section 15, item 7).
//
// Inside base_domain and anywhere inside fd<id>::/32 a miss is answered
// locally (NXDOMAIN, or NODATA for an apex or an empty intermediate name) and
// never forwarded, so lookups of the network's own names do not leak
// upstream. Negative answers in the three own zones carry a synthetic SOA
// whose serial is the manifest serial, so caches may keep them (RFC 2308).
// For names from domains the node does not own the parent zone, so their
// negative answers carry no SOA. Everything else, including unmatched names
// below an exact domains entry, is forwarded.
//
// # Forwarding
//
// The upstream list is dns.nameservers from the local config when it is not
// empty, otherwise network.nameservers from the manifest; the lists replace
// each other and are never merged (section 2, item 16). Entries equal to the
// resolver itself or inside any yggtail network on the machine are skipped
// with a warning, because they would loop. A query goes over UDP, is retried
// over TCP on truncation, with a 2 s timeout per server (section 13). Each
// exchange carries a fresh random ID, not the client's, and only an answer
// with that ID and the query's question (name case-insensitively, type and
// class) is taken; the client's ID is restored in the reply. Over UDP a
// datagram that does not match or does not parse is skipped until the
// timeout, so a forged one does not displace the real answer; over TCP a
// mismatch fails the server. An answer with the ID but no question and no
// answer records is taken only when its rcode is neither NOERROR nor
// NXDOMAIN (FORMERR from a server without EDNS, a bare REFUSED or NOTIMP),
// and like SERVFAIL and REFUSED it counts as that server's failure: the next
// server is asked at once. Servers are tried in turn and SERVFAIL comes
// back when all fail or the list is empty. A server that did not answer
// (timeout, no connection or no matching answer) goes after the others for
// 30 s, so a dead first server delays one query instead of every query; an
// answer, even SERVFAIL, clears the hold, and when every server is held all
// are tried in list order (section 15, item 170). There is no answer cache:
// systemd-resolved or the client caches.
//
// # Never an open resolver
//
// The resolver forwards, so it answers only queries from this machine and
// silently drops the rest. A query must pass two checks; both are in the
// server itself, so they hold with firewall "none", and package acl
// additionally closes the port to the network (section 13).
//
// The arrival interface: a UDP query is read only when IPV6_PKTINFO names lo
// or the node's tun. Linux reports a locally sent IPv6 packet on the
// interface that owns the destination address (tun for the node address)
// and a packet from another machine on the interface it came in on, even
// when its source is one of this machine's addresses, which a LAN host can
// send once it routes fd<id>::/32 through the machine. Start fails when lo
// or tun cannot be found. A TCP connection carries no arrival interface; a
// forged source that the listing below admits cannot complete the
// handshake, because the listing holds only addresses with a local route,
// so the SYN-ACK stays on this machine (section 15, item 185).
//
// The source: it must be an address of this machine: loopback, or an
// interface address from netlink that has a local route, that is neither
// tentative nor DAD-failed and on an interface that is up. The resolver's own address, the usual source, is
// checked before listing the interface addresses. Any other source inside an
// overlay prefix (fd<id>::/32, another yggtail network on the machine,
// 200::/7) is refused without a listing: everything that arrives over tun
// has such a source, and a member may use any address of its own /64, which
// may also be an address of this machine; such a query arrives on tun, so
// the arrival check alone does not refuse it. Start fails when the network
// id gives no prefix. A listing is reused for 2 s only to refuse: a flood of
// foreign queries costs one listing per 2 s, while an address the listing
// has is admitted only after a fresh listing still has it. A removed address
// is refused at once and a new one is admitted within 2 s (section 15, item
// 171).
//
// It listens on the node address on tun, port 53 or the port from
// dns.listen "auto:<port>". Loopback does not work: systemd-resolved sends a
// link's queries from a socket bound to that link, which cannot reach
// 127.x behind tun (section 15, item 6). The node address never changes,
// so it can be written into resolv.conf once. A bind error names dns.listen
// because another local DNS server on [::]:53 is the usual cause.
//
// # dns.system
//
// The setting only decides which of the machine's queries reach the
// resolver; [Server.Close] undoes whatever the mode changed. The node closes
// the server on stop and on transition to pending.
//
//   - "resolved": resolvectl registers the resolver on tun with routing
//     domains for base_domain, every exact name and wildcard suffix in
//     domains, and both reverse zones, and sets default-route no, so the
//     machine's other DNS never depends on the node (split DNS).
//     default-route is set first, so a partial registration never makes tun
//     the machine's default DNS route; a failed step reverts the link. The
//     list is re-registered on every manifest, and every 30 s while the last
//     registration failed, because until it succeeds the network's names go
//     to the machine's other DNS. Close runs resolvectl revert. Without
//     resolved the server still runs and a warning names the other modes.
//   - "resolv.conf": the node owns /etc/resolv.conf (nameserver = the
//     resolver, search = base_domain), all machine DNS goes through it with
//     no fallback. The original is saved to resolv.conf.orig in the state
//     directory, and the file is rewritten in place so a sandbox needs write
//     access to that one file only. The first line is an ownership marker
//     with the network id. The node refuses, keeping the file, when it is a
//     symlink (another manager owns it), when the port is not 53 (glibc has
//     no port), when the upstream list is empty, or when another network's
//     marker is present. Every 30 s and on every manifest it re-checks: if a
//     DHCP client rewrote the file, the new content becomes the original and
//     the file is taken over again. Restore writes the original back only
//     while the file still carries this network's marker; `yggtail dns
//     restore` and the init scripts call it after a crash. The in-place
//     write truncates first and syncs after writing; a crash or a full disk
//     in between leaves an empty or cut file without a complete marker.
//     While the original is saved, an empty file or a cut of the marker
//     line counts as the node's: Restore writes the original back, and a
//     takeover keeps the saved original. Restore parks the original as
//     resolv.conf.orig.restoring while it writes, so a restore cut short is
//     finished by the next restore or takeover. Any other file without the
//     marker is another program's (a DHCP client may write a shorter file
//     than before) and becomes the new original.
//   - "off": nothing on the machine is touched; the admin routes queries.
package dns
