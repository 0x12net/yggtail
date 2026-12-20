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
// slowest persistent target is swapped for a candidate that is clearly faster.
// A target that loses its slot (by the swap, while it cools down, when a
// multicast neighbor takes the slot or its record loses its public endpoint)
// is not cut but becomes an on-demand link that ages out when idle.
//
// # On-demand links
//
// A member the node exchanges traffic with gets a direct link, so traffic does
// not stay relayed through the tree. Activity is sampled from IPv6 packets
// ([Traffic]) when the node provides them, because ironwood's session counters
// include gossip and would keep every link alive (section 15, item 45). The
// link is closed after links.direct_idle_timeout without traffic unless the
// member is also a persistent target. Any authenticated outgoing link to such
// a member counts, whoever made it and whatever its URI: a link from hole
// punching goes to an observed address that is in no record, and a link left
// over from a race must age out too, so the idle close cuts every such link
// to the member, not only the first one adopted. Only link-local links are
// left alone, since multicast discovery owns them. The node's last up
// non-link-local link (in either direction) is never closed as idle: without
// it the node would dial its bootstrap hints at once and so flap once per idle
// period, losing gossip in each gap; it is closed once another link is up.
// When no endpoint of the member can be
// dialed, the key is offered on [Manager.PunchRequests] for hole punching
// (section 6.6), at most once per two minutes.
//
// # Dialing
//
// A member's private and CGNAT addresses are dialed only inside the node's
// own prefixes, like punch candidates: a record may list any address, and a
// private one elsewhere is some other network (section 15 item 135).
// Bootstrap hints are not filtered. Endpoints of one member are raced
// happy-eyeballs style: the last endpoint that worked first, then addresses
// inside our own prefixes, then quic, then tls after a short head start for
// quic. The first authenticated link wins and the other attempts are
// cancelled. Every dial to a member carries ?key= so core
// rejects any other key (key pinning). The manager never removes a link by
// transport URI alone: a member may list another member's endpoint, and once
// a call fails, another caller (a punch probe, a beacon) may link on the same
// URI, to that member or to the same key the call was pinned to (D-25,
// D-27). A cancelled attempt removes only its own call, by the id core's
// Call returned for it; a dial refused with ErrLinkAlreadyConfigured gets no
// id and keeps no attempt, since the link is another caller's. A duplicate
// or idle link is closed whoever made it, with RemovePinnedCall and its
// member's key, or no pin for a bootstrap hint without one. Each endpoint backs off exponentially
// after failures up to minutes; the counters persist in peers.cache through
// [Manager.DialCache]. A global cap on parallel attempts bounds the work a large
// or hostile record can cause.
//
// Dial state is kept per member and endpoint, not per URI: a member may list
// any address, including another member's endpoint, and a URI-keyed state
// would let its failing dials push the other member's endpoint into backoff.
// Core holds one link per transport URI, so a dial of a URI that already
// carries a link (to whichever key) is refused with ErrLinkAlreadyConfigured;
// that is no failure, the endpoint is only skipped for as long as a dial
// would take.
//
// A member chooses the addresses in its record and may reissue it at will,
// so per-endpoint state alone would give each new address a fresh start.
// Three limits are kept per member and survive changes of its list: a changed
// list is used at most once per [RecordInterval] (section 6.3), the newest
// one waiting; a failed dial also backs off the member as a whole, at most
// one step per backoff period, and a new round of dials to it starts only
// after that, or when a changed list is used: a member back with a new
// address is dialed within RecordInterval, not after a backoff of minutes;
// and every dial spends from a budget of one full record (16 dials) refilled
// at one dial per 15 s. The budget and RecordInterval, not the backoff, bound
// a churning record: a member is so dialed at most about four times a minute
// whatever its records say. A changed list keeps the member's failure count,
// so its next failure backs off further; a link to the member, in either
// direction, clears its backoff. All backoffs carry up to 25% random jitter
// so nodes do not retry in step.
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
