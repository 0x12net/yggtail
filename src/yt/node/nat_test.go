package node

import (
	"net/netip"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/natt"
)

// A member with an IPv4 and an IPv6 link reports the same tls and quic address
// through both; the node must count it once and publish nothing in its record
// (S-04). Its view may still be a punch candidate, which goes only to members.
func TestOneMemberWithTwoLinksPlantsNothing(t *testing.T) {
	const evil = "evil"
	now := time.Now()
	socket := netip.MustParseAddrPort("[::]:23235")
	links := []observedLink{
		{kind: "quic", id: "q4", remote: netip.MustParseAddrPort("203.0.113.9:40000"), socket: socket},
		{kind: "quic", id: "q6", remote: netip.MustParseAddrPort("[2001:db8::9]:40000"), socket: socket},
		{kind: "tls", remote: netip.MustParseAddrPort("203.0.113.9:40001")},
		{kind: "tls", remote: netip.MustParseAddrPort("[2001:db8::9]:40001")},
	}
	planted := "198.51.100.99:23235"
	msg := observedMessage{
		N:         7,
		Addresses: []string{planted, planted, planted, planted},
		Types:     []string{"quic", "quic", "tls", "tls"},
		Links:     []string{"q4", "q6", "", ""},
	}
	n := runtimeNode{}
	n.expected = map[string]observedRequest{evil: {nonceRequest: nonceRequest{7, now.Add(time.Minute)}}}
	n.observations = map[string][]natt.Observation{}
	n.storeObserved(evil, links, msg, now)
	obs := memberObservations(n.observations)
	// The two tls rows are ambiguous without link IDs and dropped already; the
	// two quic rows are attributed and kept.
	if len(obs) != 2 {
		t.Fatalf("stored %d observations, want 2", len(obs))
	}
	for _, o := range obs {
		if o.Member != evil {
			t.Fatalf("observation not tagged with its member: %+v", o)
		}
	}
	nat, advertised, candidates := natt.Summarize(obs, nil, []netip.AddrPort{socket}, []uint16{23235}, now)
	if nat != "unknown" || len(advertised) != 0 || len(candidates) != 1 {
		t.Fatalf("one member planted %s %v %v", nat, advertised, candidates)
	}
}
