// Package natt finds the addresses under which other members can reach this
// node through a NAT: port mappings requested from the router and addresses
// observed by neighbors.
//
// # Router mappings
//
// With nat.upnp on, [StartMappings] asks the router to forward each quic (UDP)
// and tls (TCP) listener port, at start and every 20 minutes with a one hour
// lease, so a mapping outlives a missed refresh but not a dead node. A UPnP IGD
// is tried first (WANIPConnection2, WANIPConnection1, WANPPPConnection1); when
// none answers, NAT-PMP on the default gateway. If the external port is taken,
// the next nine ports are tried, then AddAnyPortMapping (section 15, item 11).
// A router that supports only permanent leases (UPnP error 725) gets lease time
// 0; such a mapping stays until it is removed. Only IPv4 listeners bound to
// all addresses or to the LAN address facing the router are mapped; IPv6 needs
// no mapping.
//
// IGD entries carry the description yggtail-<network id>-<first 8 hex digits
// of the node key> ([Description]), so each member on a LAN can tell its own
// entries from another member's. A permanent lease outlives a crash, and a
// removal at shutdown may time out; if the node's LAN address or listener port
// changes before the next start, nothing would renew or remove the old entry.
// So at the first refresh the IGD answered completely, the node lists the
// IGD's entries (at most 256, within 10 s) and deletes those with its
// description and protocol that it did not just create or renew, whatever
// their internal client. A listing the IGD did not answer is tried again at
// the next refresh.
//
// A refresh tells "the gateway did not answer" (SSDP found nothing, a timeout,
// a transport error) from "the gateway answered" (a SOAP fault, a NAT-PMP
// result code, an unusable external address). Without an answer the leases of
// the affected listeners are kept, and still advertised, until their lease
// time runs out (the loop wakes at the earliest expiry to withdraw them on
// time). The refresh is retried after 30 s, doubling up to five minutes, while
// such a lease is held, and at start until the backoff reaches five minutes;
// a gateway with neither UPnP nor NAT-PMP is then searched for only every 20
// minutes. With an answer, a lease that was not renewed is removed from the
// router. An IGD entry is deleted only if it still points to our port and host
// and carries our description, because the router may have handed the
// external port to someone else. A mapping whose removal failed stops being
// advertised and is retried later; mappings are also removed on shutdown.
//
// # Validating router answers
//
// SSDP and NAT-PMP are unauthenticated, and any LAN host can answer SSDP. A
// router answer could otherwise put an address of the attacker's choice into
// the node's signed endpoint record, steering other members' dials, and a
// Location URL of its choice would make the node fetch it. So the node runs the
// SSDP search itself (goupnp's discovery fetches every Location with a client
// that follows redirects and reads without limit) and drops an answer unless
// both its sender and its Location host are the gateway of the default route,
// before any HTTP request. The Location host must be the gateway's IPv4
// literal (any port, no userinfo). A LAN host can still spoof UDP from
// the gateway's IP, so one search fetches at most 128 distinct Locations, the
// search and all description fetches share one 12 s deadline, and the
// descriptions are fetched one at a time as answers arrive, each within 2 s so
// a few Locations on filtered ports do not use the deadline, stopping at the
// first device with a usable WAN service. The cap bounds fetches, not answers
// read: the search listens for its whole five seconds, so spoofed answers
// with dead Locations sent before the router's own do not hide it. Only a
// flood of more than 128 distinct Locations ahead of the router's answer
// still can; against that, the Location that last gave a usable WAN service
// is fetched first, by unicast and still only if it points to the gateway, at
// each refresh, so a router found once stays found: the Location is kept
// across a failed fetch and dropped only when the device answered without a
// usable WAN service. The description and SOAP requests
// use a client with no proxy, no redirects, a timeout and a 256 KiB body
// limit; the SOAP control URL must point to the gateway too. The reported
// external IP must be public unicast IPv4. The node publishes a mapping only
// while a member has recently observed it at that external IP (the port may
// differ), which [Confirmed] checks (section 15, item 82).
//
// # Observed addresses
//
// Neighbors report the address they see a link come from (section 6.5).
// [Summarize] classifies the NAT per listening socket and address family and
// picks what to advertise. Views are counted per member key, never per source
// IP: the backing of an address is the largest set of its members that can
// each be paired with a distinct IP they reported from, so a member with links
// from two IPs (IPv4 and IPv6, say) is one observer, and so are several
// members behind one IP. A member that reports conflicting addresses for one
// socket abstains. The address backed by the most independent observers wins
// if at least two back it and no other address has as many; it means none (the
// local address) or cone and is advertised. A tie is unknown, so one lying
// member cannot outvote an honest one. Symmetric needs two independent
// observers, no address backed by two and different ports: a node with just
// two public neighbors must still see its symmetric NAT, or two symmetric
// nodes would try to punch. A liar can therefore turn a cone into unknown, or
// into symmetric only when it is one of two observers; among three the honest
// pair still backs the cone address. The node reports symmetric only if every
// socket is symmetric, because one usable listener is enough for a direct
// path. A tls or quic address enters the signed record only when two
// independent observers report it, so a single member cannot plant an address
// there (invariant 27). A quic punch candidate needs one member's view: a node
// with a single public neighbor must still be able to punch, candidates go
// only to members over the session, the receiver filters them (section 6.6),
// and a planted one costs only probes. Observations older than eleven minutes
// are ignored, so the result follows network changes.
package natt
