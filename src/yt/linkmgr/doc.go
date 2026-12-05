// Package linkmgr decides which outgoing transport links a node keeps and
// dials them through core.
//
// The node feeds [Manager.Update] with the members' endpoint records, the
// bootstrap hints and the prefixes of its own interfaces; [Manager.Run] then
// steps about once a second, faster while dials are in flight, and at once on
// each update. Everything is driven by what core reports (GetPeers,
// GetSessions), so the manager keeps no link state that core could contradict.
//
// # Persistent links
//
// A small number of members (links.persistent) are kept linked so the node
// stays part of the mesh. Only members whose record has a public endpoint
// qualify, since others are rarely dialable. Links from multicast discovery
// count toward the target: a LAN neighbor already connects the node. Members
// with measured latency come first, the rest in a random order fixed per
// member, so nodes do not all pick the same few targets. Every ten minutes the
// slowest persistent target is swapped for a candidate that is clearly faster;
// the old link is not cut but becomes an on-demand link that ages out when idle.
//
// # On-demand links
//
// A member the node exchanges traffic with gets a direct link, so traffic does
// not stay relayed through the tree. Activity is sampled from IPv6 packets
// ([Traffic]) when the node provides them, because ironwood's session counters
// include gossip and would keep every link alive (section 15, item 45). The
// link is closed after links.direct_idle_timeout without traffic unless the
// member is also a persistent target. When no endpoint of the member can be
// dialed, the key is offered on [Manager.PunchRequests] for hole punching
// (section 6.6), at most once per two minutes.
//
// # Dialing
//
// Endpoints of one member are raced happy-eyeballs style: the last endpoint
// that worked first, then addresses inside our own prefixes, then quic, then
// tls after a short head start for quic. The first authenticated link wins and
// the other attempts are cancelled. Every dial to a member carries ?key= so core
// rejects any other key (key pinning). Each endpoint backs off exponentially
// after failures up to minutes; the counters persist in peers.cache through
// [Manager.DialCache]. A global cap on parallel attempts bounds the work a large
// or hostile record can cause.
//
// When endpoints leave a record, pending dials to them are cancelled, but
// established links are left alone: revoking a member is the node's job, and
// it keeps a removed member linked briefly to deliver the manifest that
// removes it.
//
// # Bootstrap
//
// Hints from the invite, --bootstrap and connect are dialed only while the node
// has no links at all (section 15, item 16). A hint may carry ?key= and is then
// pinned; an unpinned hint is still safe because KeyFilter admits only members
// of the stored manifest. While the node has no links, a dial to a known member
// key (a record or a pinned hint) is preceded by one push of the node's
// manifest per round ([Manager.UsePush], section 6.7), so a peer on an older
// manifest learns about this node before the link is filtered.
//
// # Duplicates
//
// When a member is linked both ways, the node with the larger key closes its
// outgoing link, the same rule core applies after the handshake (section 6.4).
package linkmgr
