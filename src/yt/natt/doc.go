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
// Only IPv4 listeners bound to all addresses or to the LAN address facing the
// router are mapped; IPv6 needs no mapping.
//
// Mappings are removed on shutdown and when a refresh no longer obtains them.
// An IGD entry is deleted only if it still points to our port and host and
// carries our description, because the router may have handed the external
// port to someone else. A mapping whose removal failed stops being advertised
// and is retried later. After a crash the lease expires on its own.
//
// # Validating router answers
//
// SSDP and NAT-PMP are unauthenticated, and any LAN host can answer SSDP. A
// router answer could otherwise put an address of the attacker's choice into
// the node's signed endpoint record, steering other members' dials. So a
// responder is used only if it is the gateway of the default route (for UPnP,
// both the device Location and the SOAP control URL must point to it, since
// goupnp does not expose the SSDP source), and the reported external IP must be
// public unicast IPv4. The node publishes a mapping only while a member has
// recently observed it at that external IP (the port may differ), which
// [Confirmed] checks (section 15, item 82).
//
// # Observed addresses
//
// Neighbors report the address they see a link come from (section 6.5).
// [Summarize] classifies the NAT per listening socket and picks what to
// advertise. A socket needs views from at least two observer IPs; the same
// address everywhere means none or cone and is advertised, differing ports mean
// symmetric and are not. The node reports symmetric only if every socket is
// symmetric, because one usable listener is enough for a direct path. A tls
// address is advertised only when two observers with different IPs agree, so a
// single member cannot plant an address in the record. Observations older than
// eleven minutes are ignored, so the result follows network changes.
package natt
