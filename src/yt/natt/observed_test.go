package natt

import (
	"net/netip"
	"slices"
	"testing"
	"time"
)

func TestClassifyIndependentObservers(t *testing.T) {
	now := time.Now()
	local := []netip.Addr{netip.MustParseAddr("192.168.1.5")}
	socket := netip.MustParseAddrPort("0.0.0.0:23235")
	first := netip.MustParseAddr("203.0.113.5")
	second := netip.MustParseAddr("203.0.113.6")
	for _, c := range []struct {
		name     string
		a, b     string
		observer netip.Addr
		age      time.Duration
		want     string
	}{
		{"local", "192.168.1.5:23235", "192.168.1.5:23235", second, 0, "none"},
		{"preserved mapping", "198.51.100.7:23235", "198.51.100.7:23235", second, 0, "cone"},
		{"new port", "198.51.100.7:23235", "198.51.100.7:41111", second, 0, "symmetric"},
		{"same observer", "198.51.100.7:23235", "198.51.100.7:23235", first, 0, "unknown"},
		{"expired", "198.51.100.7:23235", "198.51.100.7:23235", second, 12 * time.Minute, "unknown"},
	} {
		t.Run(c.name, func(t *testing.T) {
			obs := []Observation{{first, netip.MustParseAddrPort(c.a), "quic", now, socket}, {c.observer, netip.MustParseAddrPort(c.b), "quic", now.Add(-c.age), socket}, {second, netip.MustParseAddrPort("203.0.113.60:33333"), "tls", now, netip.AddrPort{}}}
			nat, ad, candidates := Summarize(obs, local, []netip.AddrPort{socket}, []uint16{23235}, now)
			if nat != c.want || len(candidates) == 0 {
				t.Fatal(nat, candidates)
			}
			if (nat == "symmetric" || nat == "unknown") && len(ad) > 0 {
				t.Fatal("advertised unstable mapping", ad)
			}
		})
	}
}

func TestClassifyMultipleSockets(t *testing.T) {
	now := time.Now()
	a := netip.MustParseAddrPort("0.0.0.0:23235")
	b := netip.MustParseAddrPort("0.0.0.0:23101")
	sockets := []netip.AddrPort{a, b}
	first := netip.MustParseAddr("203.0.113.5")
	second := netip.MustParseAddr("203.0.113.6")
	observe := func(socket netip.AddrPort, source netip.Addr, port uint16) Observation {
		return Observation{Source: source, Address: netip.AddrPortFrom(netip.MustParseAddr("198.51.100.5"), port), Transport: "quic", At: now, Socket: socket}
	}
	for _, test := range []struct {
		name   string
		rows   []Observation
		kind   string
		stable []string
	}{
		{"two stable ports", []Observation{observe(a, first, 4000), observe(b, first, 5000), observe(a, second, 4000), observe(b, second, 5000)}, "cone", []string{"quic://198.51.100.5:4000", "quic://198.51.100.5:5000"}},
		{"one observer per port", []Observation{observe(a, first, 4000), observe(b, second, 5000)}, "unknown", nil},
		{"stable and symmetric", []Observation{observe(a, first, 4000), observe(a, second, 4000), observe(b, first, 5000), observe(b, second, 5001)}, "cone", []string{"quic://198.51.100.5:4000"}},
		{"symmetric and unknown", []Observation{observe(a, first, 4000), observe(a, second, 4001)}, "unknown", nil},
		{"both symmetric", []Observation{observe(a, first, 4000), observe(a, second, 4001), observe(b, first, 5000), observe(b, second, 5001)}, "symmetric", nil},
		{"conflicting observer", []Observation{observe(a, first, 4000), observe(a, first, 4001), observe(a, second, 4000)}, "unknown", nil},
		{"unattributed", []Observation{observe(netip.AddrPort{}, first, 4000), observe(netip.AddrPort{}, second, 4000)}, "unknown", nil},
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

func TestTLSObservationNeedsTwoObservers(t *testing.T) {
	now := time.Now()
	seen := netip.MustParseAddrPort("198.51.100.9:23235")
	tls := func(source string) Observation {
		return Observation{Source: netip.MustParseAddr(source), Address: seen, Transport: "tls", At: now}
	}
	for _, c := range []struct {
		name string
		rows []Observation
		want []string
	}{
		{"one observer", []Observation{tls("203.0.113.1")}, nil},
		{"same observer twice", []Observation{tls("203.0.113.1"), tls("::ffff:203.0.113.1")}, nil},
		{"two observers", []Observation{tls("203.0.113.1"), tls("203.0.113.2")}, []string{"tls://" + seen.String()}},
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
	for _, observer := range []string{"203.0.113.1", "203.0.113.2"} {
		source := netip.MustParseAddr(observer)
		observations = append(observations,
			Observation{Source: source, Address: seenA, Transport: "quic", At: now, Socket: socketA},
			Observation{Source: source, Address: seenB, Transport: "quic", At: now, Socket: socketB},
		)
	}
	kind, advertised, _ := Summarize(observations, nil, []netip.AddrPort{socketA, socketB}, nil, now)
	want := []string{"quic://" + seenA.String(), "quic://" + seenB.String()}
	if kind != "cone" || !slices.Equal(advertised, want) {
		t.Fatalf("got %s %v, want cone %v", kind, advertised, want)
	}
}
