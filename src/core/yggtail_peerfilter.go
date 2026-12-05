package core

import "net"

// yggtail: name resolution is a variable so tests can check that PeerFilter
// applies to the addresses a host name resolves to.
var lookupIP = net.LookupIP

// yggtail: PeerFilter applies to every address a dial resolves to. A dial bound
// to an interface (multicast beacons) may still reach a link-local unicast
// address: the interface pins it to one link, and PeerFilter cannot see the zone.
func (l *links) peerAllowed(ip net.IP, sintf string) bool {
	if sintf != "" && ip.IsLinkLocalUnicast() {
		return true
	}
	f := l.core.config.peerFilter
	return f == nil || f(ip)
}
