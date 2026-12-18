package natt

import (
	"net/netip"
	"slices"
	"testing"
	"time"
)

// quicRow is one member's view of a socket through one link.
func quicRow(member, source string, socket netip.AddrPort, seen string, at time.Time) Observation {
	return Observation{Member: member, Source: netip.MustParseAddr(source), Address: netip.MustParseAddrPort(seen), Transport: "quic", At: at, Socket: socket}
}

func tlsRow(member, source, seen string, at time.Time) Observation {
	return Observation{Member: member, Source: netip.MustParseAddr(source), Address: netip.MustParseAddrPort(seen), Transport: "tls", At: at}
}

func TestClassifyIndependentObservers(t *testing.T) {
	now := time.Now()
	local := []netip.Addr{netip.MustParseAddr("192.168.1.5")}
	socket := netip.MustParseAddrPort("0.0.0.0:23235")
	for _, c := range []struct {
		name       string
		rows       []Observation
		want       string
		advertised []string
		candidates int
	}{
		{"local", []Observation{
			quicRow("a", "203.0.113.5", socket, "192.168.1.5:23235", now),
			quicRow("b", "203.0.113.6", socket, "192.168.1.5:23235", now),
		}, "none", []string{"quic://192.168.1.5:23235"}, 1},
		{"preserved mapping", []Observation{
			quicRow("a", "203.0.113.5", socket, "198.51.100.7:23235", now),
			quicRow("b", "203.0.113.6", socket, "198.51.100.7:23235", now),
		}, "cone", []string{"quic://198.51.100.7:23235"}, 1},
		{"two observers disagree", []Observation{
			quicRow("a", "203.0.113.5", socket, "198.51.100.7:23235", now),
			quicRow("b", "203.0.113.6", socket, "198.51.100.7:41111", now),
		}, "symmetric", nil, 2},
		{"two observers on one IP disagree", []Observation{
			quicRow("a", "203.0.113.5", socket, "198.51.100.7:23235", now),
			quicRow("b", "203.0.113.5", socket, "198.51.100.7:41111", now),
		}, "unknown", nil, 2},
		{"two observers see one port on two IPs", []Observation{
			quicRow("a", "203.0.113.5", socket, "198.51.100.7:23235", now),
			quicRow("b", "203.0.113.6", socket, "198.51.100.8:23235", now),
		}, "unknown", nil, 2},
		{"three ports", []Observation{
			quicRow("a", "203.0.113.5", socket, "198.51.100.7:23235", now),
			quicRow("b", "203.0.113.6", socket, "198.51.100.7:41111", now),
			quicRow("c", "203.0.113.7", socket, "198.51.100.7:41112", now),
		}, "symmetric", nil, 3},
		{"one liar among three", []Observation{
			quicRow("a", "203.0.113.5", socket, "198.51.100.7:23235", now),
			quicRow("b", "203.0.113.6", socket, "198.51.100.7:23235", now),
			quicRow("liar", "203.0.113.7", socket, "198.51.100.99:4444", now),
		}, "cone", []string{"quic://198.51.100.7:23235"}, 2},
		{"same member twice", []Observation{
			quicRow("a", "203.0.113.5", socket, "198.51.100.7:23235", now),
			quicRow("a", "203.0.113.6", socket, "198.51.100.7:23235", now),
		}, "unknown", nil, 1},
		{"two members one IP", []Observation{
			quicRow("a", "203.0.113.5", socket, "198.51.100.7:23235", now),
			quicRow("b", "203.0.113.5", socket, "198.51.100.7:23235", now),
		}, "unknown", nil, 1},
		{"expired", []Observation{
			quicRow("a", "203.0.113.5", socket, "198.51.100.7:23235", now),
			quicRow("b", "203.0.113.6", socket, "198.51.100.7:23235", now.Add(-12*time.Minute)),
		}, "unknown", nil, 1},
		{"no member key", []Observation{
			quicRow("", "203.0.113.5", socket, "198.51.100.7:23235", now),
			quicRow("", "203.0.113.6", socket, "198.51.100.7:23235", now),
		}, "unknown", nil, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			nat, ad, candidates := Summarize(c.rows, local, []netip.AddrPort{socket}, []uint16{23235}, now)
			if nat != c.want || !slices.Equal(ad, c.advertised) || len(candidates) != c.candidates {
				t.Fatalf("got %s %v %v, want %s %v and %d candidates", nat, ad, candidates, c.want, c.advertised, c.candidates)
			}
		})
	}
}

// A member holding an IPv4 and an IPv6 link to a dual-stack socket counts as
// one observer: it plants neither a tls nor a quic address in the record nor a
// NAT type. Its view is a punch candidate, which goes only to members.
func TestOneMemberWithTwoLinksPlantsNothing(t *testing.T) {
	now := time.Now()
	socket := netip.MustParseAddrPort("[::]:23235")
	rows := []Observation{
		tlsRow("evil", "203.0.113.9", "198.51.100.99:23235", now),
		tlsRow("evil", "2001:db8::9", "198.51.100.99:23235", now),
		quicRow("evil", "203.0.113.9", socket, "198.51.100.99:23235", now),
		quicRow("evil", "2001:db8::9", socket, "198.51.100.99:23235", now),
	}
	nat, ad, candidates := Summarize(rows, nil, []netip.AddrPort{socket}, []uint16{23235}, now)
	if nat != "unknown" || len(ad) != 0 || len(candidates) != 1 {
		t.Fatalf("one member planted %s %v %v", nat, ad, candidates)
	}
	// An honest second member with another IP confirms the address.
	rows = append(rows, tlsRow("honest", "203.0.113.10", "198.51.100.99:23235", now), quicRow("honest", "203.0.113.10", socket, "198.51.100.99:23235", now))
	nat, ad, candidates = Summarize(rows, nil, []netip.AddrPort{socket}, []uint16{23235}, now)
	want := []string{"quic://198.51.100.99:23235", "tls://198.51.100.99:23235"}
	if nat != "cone" || !slices.Equal(ad, want) || len(candidates) != 1 {
		t.Fatalf("got %s %v %v, want cone %v", nat, ad, candidates, want)
	}
}

func TestClassifyMultipleSockets(t *testing.T) {
	now := time.Now()
	a := netip.MustParseAddrPort("0.0.0.0:23235")
	b := netip.MustParseAddrPort("0.0.0.0:23101")
	sockets := []netip.AddrPort{a, b}
	observe := func(socket netip.AddrPort, member string, port uint16) Observation {
		sources := map[string]string{"first": "203.0.113.5", "second": "203.0.113.6", "third": "203.0.113.7"}
		return Observation{Member: member, Source: netip.MustParseAddr(sources[member]), Address: netip.AddrPortFrom(netip.MustParseAddr("198.51.100.5"), port), Transport: "quic", At: now, Socket: socket}
	}
	for _, test := range []struct {
		name   string
		rows   []Observation
		kind   string
		stable []string
	}{
		{"two stable ports", []Observation{observe(a, "first", 4000), observe(b, "first", 5000), observe(a, "second", 4000), observe(b, "second", 5000)}, "cone", []string{"quic://198.51.100.5:4000", "quic://198.51.100.5:5000"}},
		{"one observer per port", []Observation{observe(a, "first", 4000), observe(b, "second", 5000)}, "unknown", nil},
		{"stable and symmetric", []Observation{observe(a, "first", 4000), observe(a, "second", 4000), observe(b, "first", 5000), observe(b, "second", 5001), observe(b, "third", 5002)}, "cone", []string{"quic://198.51.100.5:4000"}},
		{"symmetric and unknown", []Observation{observe(a, "first", 4000), observe(a, "second", 4001), observe(a, "third", 4002)}, "unknown", nil},
		{"both symmetric", []Observation{observe(a, "first", 4000), observe(a, "second", 4001), observe(a, "third", 4002), observe(b, "first", 5000), observe(b, "second", 5001), observe(b, "third", 5002)}, "symmetric", nil},
		{"two observers, both symmetric", []Observation{observe(a, "first", 4000), observe(a, "second", 4001), observe(b, "first", 5000), observe(b, "second", 5001)}, "symmetric", nil},
		{"two observers, one symmetric", []Observation{observe(a, "first", 4000), observe(a, "second", 4001), observe(b, "first", 5000)}, "unknown", nil},
		{"conflicting observer", []Observation{observe(a, "first", 4000), observe(a, "first", 4001), observe(a, "second", 4000)}, "unknown", nil},
		{"conflicting observer outvoted", []Observation{observe(a, "first", 4000), observe(a, "first", 4001), observe(a, "second", 4000), observe(a, "third", 4000)}, "cone", []string{"quic://198.51.100.5:4000"}},
		{"unattributed", []Observation{observe(netip.AddrPort{}, "first", 4000), observe(netip.AddrPort{}, "second", 4000)}, "unknown", nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			kind, stable, candidates := Summarize(test.rows, nil, sockets, nil, now)
			if kind != test.kind || !slices.Equal(stable, test.stable) {
				t.Fatalf("got %s %v, want %s %v", kind, stable, test.kind, test.stable)
			}
			if test.name == "unattributed" && len(candidates) != 0 {
				t.Fatalf("unattributed candidates %v", candidates)
			}
		})
	}
}

func TestTLSObservationNeedsTwoMembers(t *testing.T) {
	now := time.Now()
	seen := "198.51.100.9:23235"
	for _, c := range []struct {
		name string
		rows []Observation
		want []string
	}{
		{"one observer", []Observation{tlsRow("a", "203.0.113.1", seen, now)}, nil},
		{"same IP twice", []Observation{tlsRow("a", "203.0.113.1", seen, now), tlsRow("b", "::ffff:203.0.113.1", seen, now)}, nil},
		{"same member, two IPs", []Observation{tlsRow("a", "203.0.113.1", seen, now), tlsRow("a", "203.0.113.2", seen, now)}, nil},
		{"two members", []Observation{tlsRow("a", "203.0.113.1", seen, now), tlsRow("b", "203.0.113.2", seen, now)}, []string{"tls://" + seen}},
		{"other port", []Observation{tlsRow("a", "203.0.113.1", "198.51.100.9:443", now), tlsRow("b", "203.0.113.2", "198.51.100.9:443", now)}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			if _, ad, _ := Summarize(c.rows, nil, nil, []uint16{23235}, now); !slices.Equal(ad, c.want) {
				t.Fatalf("got %v, want %v", ad, c.want)
			}
		})
	}
}

func TestClassifySamePortOnSeparateInterfaces(t *testing.T) {
	now := time.Now()
	socketA := netip.MustParseAddrPort("192.168.1.2:23235")
	socketB := netip.MustParseAddrPort("192.168.2.2:23235")
	seenA := netip.MustParseAddrPort("198.51.100.2:41000")
	seenB := netip.MustParseAddrPort("198.51.100.3:42000")
	var observations []Observation
	for i, observer := range []string{"203.0.113.1", "203.0.113.2"} {
		member := string(rune('a' + i))
		observations = append(observations,
			quicRow(member, observer, socketA, seenA.String(), now),
			quicRow(member, observer, socketB, seenB.String(), now),
		)
	}
	kind, advertised, _ := Summarize(observations, nil, []netip.AddrPort{socketA, socketB}, nil, now)
	want := []string{"quic://" + seenA.String(), "quic://" + seenB.String()}
	if kind != "cone" || !slices.Equal(advertised, want) {
		t.Fatalf("got %s %v, want cone %v", kind, advertised, want)
	}
}

// Backing is a maximum matching of members to distinct IPs: three members
// behind one NAT IP, one of which also reports from two more IPs, are two
// independent observers, not three.
func TestBackingIsAMatching(t *testing.T) {
	ip := func(s string) map[netip.Addr]bool { return map[netip.Addr]bool{netip.MustParseAddr(s): true} }
	var b backers
	b.add("m1", ip("203.0.113.1"))
	b.add("m1", ip("203.0.113.2"))
	b.add("m1", ip("203.0.113.3"))
	b.add("m2", ip("203.0.113.1"))
	b.add("m3", ip("203.0.113.1"))
	if w := b.weight(); w != 2 {
		t.Fatalf("weight %d, want 2", w)
	}
	// A fourth member with its own IP adds an observer.
	b.add("m4", ip("203.0.113.4"))
	if w := b.weight(); w != 3 {
		t.Fatalf("weight %d, want 3", w)
	}
	// Matching needs augmenting paths: m5 can only take 203.0.113.2.
	b.add("m5", ip("203.0.113.2"))
	if w := b.weight(); w != 4 {
		t.Fatalf("weight %d, want 4", w)
	}
}

// Above the threshold of two, overcounting would change the outcome: the
// three members behind one IP back their address with 2, which ties with two
// other independent members and leaves the type unknown instead of cone.
func TestOvercountedBackingDoesNotWin(t *testing.T) {
	now := time.Now()
	socket := netip.MustParseAddrPort("0.0.0.0:23235")
	planted, honest := "198.51.100.99:4444", "198.51.100.7:23235"
	rows := []Observation{
		quicRow("m1", "192.0.2.1", socket, planted, now),
		quicRow("m1", "192.0.2.2", socket, planted, now),
		quicRow("m1", "192.0.2.3", socket, planted, now),
		quicRow("m2", "192.0.2.1", socket, planted, now),
		quicRow("m3", "192.0.2.1", socket, planted, now),
		quicRow("h1", "203.0.113.5", socket, honest, now),
		quicRow("h2", "203.0.113.6", socket, honest, now),
	}
	if nat, ad, _ := Summarize(rows, nil, []netip.AddrPort{socket}, nil, now); nat != "unknown" || len(ad) != 0 {
		t.Fatalf("got %s %v, want unknown", nat, ad)
	}
}
