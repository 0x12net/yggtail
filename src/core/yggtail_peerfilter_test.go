package core

import (
	"errors"
	"net"
	"net/url"
	"slices"
	"testing"
)

// yggtail: PeerFilter applies to resolved names; interface-bound link-local
// dials (multicast beacons) bypass it.
func TestPeerFilterAfterResolution(t *testing.T) {
	lookupIP = func(host string) ([]net.IP, error) {
		if host == "evil.example" {
			return []net.IP{net.ParseIP("fe80::1"), net.ParseIP("169.254.1.1"), net.ParseIP("203.0.113.1")}, nil
		}
		return net.LookupIP(host)
	}
	t.Cleanup(func() { lookupIP = net.LookupIP })
	c := Core{log: GetLoggerWithPrefix("", false)}
	c.links.core = &c
	c.config.peerFilter = func(ip net.IP) bool { return !ip.IsLinkLocalUnicast() }
	dial := func(raw, sintf string) []string {
		var tried []string
		u, _ := url.Parse(raw)
		_, _ = c.links.findSuitableIP(u, sintf, func(_ string, ip net.IP, _ int) (net.Conn, error) {
			tried = append(tried, ip.String())
			return nil, errors.New("test")
		})
		return tried
	}
	if got := dial("tls://evil.example:1", ""); !slices.Equal(got, []string{"203.0.113.1"}) {
		t.Fatalf("resolved name dialed %v", got)
	}
	if got := dial("tls://[fe80::1]:1", ""); len(got) != 0 {
		t.Fatalf("unscoped link-local literal dialed %v", got)
	}
	if got := dial("tls://169.254.1.1:1", ""); len(got) != 0 {
		t.Fatalf("unscoped 169.254 literal dialed %v", got)
	}
	if got := dial("tls://[fe80::1]:1", "eth0"); !slices.Equal(got, []string{"fe80::1"}) {
		t.Fatalf("multicast link-local dial blocked: %v", got)
	}
}
