package linkmgr

import (
	"crypto/ed25519"
	"fmt"
	"net/netip"
	"sync/atomic"
	"testing"
)

// BenchmarkTrafficMark is the per-packet activity mark of the TUN path: from
// one goroutine and from all CPUs, on different keys, through one mutex.
func BenchmarkTrafficMark(b *testing.B) {
	keys := make([]ed25519.PublicKey, 64)
	for i := range keys {
		keys[i] = make(ed25519.PublicKey, ed25519.PublicKeySize)
		keys[i][0], keys[i][1] = byte(i), 1
	}
	b.Run("serial", func(b *testing.B) {
		var t Traffic
		b.ReportAllocs()
		for i := range b.N {
			t.Mark(keys[i%len(keys)])
		}
	})
	b.Run("parallel", func(b *testing.B) {
		var t Traffic
		var next atomic.Int64
		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			k := keys[int(next.Add(1))%len(keys)]
			for pb.Next() {
				t.Mark(k)
			}
		})
	})
}

// BenchmarkCandidates orders the endpoints of one member for a dial round.
func BenchmarkCandidates(b *testing.B) {
	m := New(nil, "self", 2, 0, nil)
	m.local = []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("fd00::/64")}
	var uris []string
	for i := range 8 {
		scheme := []string{"quic", "tls"}[i%2]
		uris = append(uris, fmt.Sprintf("%s://192.0.2.%d:%d", scheme, i+1, 9000+i), fmt.Sprintf("%s://192.168.1.%d:9000", scheme, i+1))
	}
	m.dial[endpointID{"key", uris[3]}] = DialState{LastOK: 100}
	b.ReportAllocs()
	for range b.N {
		if got := m.candidates("key", uris); len(got) != len(uris) {
			b.Fatal(len(got))
		}
	}
}
