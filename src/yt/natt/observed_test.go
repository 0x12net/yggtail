package natt

import (
	"net/netip"
	"testing"
	"time"
)

func TestClassifyIndependentObservers(t *testing.T) {
	now := time.Now()
	local := []netip.Addr{netip.MustParseAddr("192.168.1.5")}
	first := netip.MustParseAddr("203.0.113.5")
	second := netip.MustParseAddr("203.0.113.6")
	for _, c := range []struct {
		name     string
		a, b     string
		observer netip.Addr
		age      time.Duration
		want     string
	}{
		{"local", "192.168.1.5:23100", "192.168.1.5:23100", second, 0, "none"},
		{"preserved mapping", "198.51.100.7:23100", "198.51.100.7:23100", second, 0, "cone"},
		{"new port", "198.51.100.7:23100", "198.51.100.7:41111", second, 0, "symmetric"},
		{"same observer", "198.51.100.7:23100", "198.51.100.7:23100", first, 0, "unknown"},
		{"expired", "198.51.100.7:23100", "198.51.100.7:23100", second, 12 * time.Minute, "unknown"},
	} {
		t.Run(c.name, func(t *testing.T) {
			obs := []Observation{{first, netip.MustParseAddrPort(c.a), "quic", now}, {c.observer, netip.MustParseAddrPort(c.b), "quic", now.Add(-c.age)}, {second, netip.MustParseAddrPort("203.0.113.60:33333"), "tls", now}}
			nat, ad, candidates := Summarize(obs, local, []uint16{23100}, []uint16{23100}, now)
			if nat != c.want || len(candidates) == 0 {
				t.Fatal(nat, candidates)
			}
			if (nat == "symmetric" || nat == "unknown") && len(ad) > 0 {
				t.Fatal("advertised unstable mapping", ad)
			}
		})
	}
}
