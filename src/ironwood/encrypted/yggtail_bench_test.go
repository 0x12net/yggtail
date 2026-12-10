package encrypted

import (
	"bytes"
	"crypto/ed25519"
	"net"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
)

func newBenchSessionNode(tb testing.TB, hybrid bool) *PacketConn {
	tb.Helper()
	if hybrid { // as deployed by yggtail
		id, err := keys.GenerateMLDSA65()
		if err != nil {
			tb.Fatal(err)
		}
		pc, err := NewHybridPacketConn(id, func(types.NodeID, bool, []byte) bool { return true })
		if err != nil {
			tb.Fatal(err)
		}
		return pc
	}
	_, sk, err := ed25519.GenerateKey(nil)
	if err != nil {
		tb.Fatal(err)
	}
	pc, err := NewPacketConn(sk)
	if err != nil {
		tb.Fatal(err)
	}
	return pc
}

func connectSessionNodes(a, b *PacketConn) {
	c, d := net.Pipe()
	go func() { _ = a.HandleConn(ed25519.PublicKey(b.LocalAddr().(types.Addr)), c, 0) }()
	go func() { _ = b.HandleConn(ed25519.PublicKey(a.LocalAddr().(types.Addr)), d, 0) }()
}

func sessionPathKnown(a, b *PacketConn) bool {
	target := ed25519.PublicKey(b.LocalAddr().(types.Addr))
	for _, path := range a.PacketConn.Debug.GetPaths() {
		if path.Key.Equal(target) {
			return true
		}
	}
	return false
}

// Warm only the routing layer. Session setup remains entirely unmeasured
// until the first application write (no session messages are sent here).
func waitSessionPaths(tb testing.TB, a, b *PacketConn) {
	tb.Helper()
	deadline := time.Now().Add(12 * time.Second)
	for {
		a.SendLookup(ed25519.PublicKey(b.LocalAddr().(types.Addr)))
		b.SendLookup(ed25519.PublicKey(a.LocalAddr().(types.Addr)))
		if sessionPathKnown(a, b) && sessionPathKnown(b, a) {
			return
		}
		if time.Now().After(deadline) {
			tb.Fatal("routing paths did not converge")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func benchmarkPair(tb testing.TB, hybrid bool) (*PacketConn, *PacketConn, func()) {
	tb.Helper()
	a, b := newBenchSessionNode(tb, hybrid), newBenchSessionNode(tb, hybrid)
	connectSessionNodes(a, b)
	waitSessionPaths(tb, a, b)
	// The legacy network reader is started by ReadFrom. Keep the sender's
	// reader draining so session responses get processed as they arrive.
	done := make(chan struct{})
	go func() {
		defer close(done)
		var scratch [1]byte
		for {
			if _, _, err := a.ReadFrom(scratch[:]); err != nil {
				return
			}
		}
	}()
	return a, b, func() {
		_ = a.Close()
		_ = b.Close()
		<-done
	}
}

func sessionRoundTrip(tb testing.TB, a, b *PacketConn, payload, buf []byte) {
	tb.Helper()
	n, err := a.WriteTo(payload, b.LocalAddr())
	if err != nil || n != len(payload) {
		tb.Fatalf("session write: n=%d err=%v", n, err)
	}
	n, from, err := b.ReadFrom(buf)
	if err != nil || n != len(payload) || !bytes.Equal(payload, buf[:n]) || from.String() != a.LocalAddr().String() {
		tb.Fatalf("session read: n=%d from=%v err=%v", n, from, err)
	}
}

// Run with a fixed iteration count (e.g. -benchtime=3x). Each sample builds
// fresh routing endpoints outside the timer, so only handshake and first
// payload delivery contribute to the reported setup latency.
func BenchmarkSessionSetup(b *testing.B) {
	for _, tc := range []struct {
		name   string
		hybrid bool
	}{{"legacy", false}, {"hybrid", true}} {
		b.Run(tc.name, func(b *testing.B) {
			payload := []byte("first payload")
			buf := make([]byte, len(payload))
			for range b.N {
				b.StopTimer()
				a, receiver, closePair := benchmarkPair(b, tc.hybrid)
				_ = receiver.SetReadDeadline(time.Now().Add(12 * time.Second))
				b.StartTimer()
				sessionRoundTrip(b, a, receiver, payload, buf)
				b.StopTimer()
				closePair()
			}
		})
	}
}

// Measures bulk delivery through an established session with one 64 KiB
// datagram in flight, avoiding losses from the router's finite packet queues.
func BenchmarkSessionThroughput(b *testing.B) {
	for _, tc := range []struct {
		name   string
		hybrid bool
	}{{"legacy", false}, {"hybrid", true}} {
		b.Run(tc.name, func(b *testing.B) {
			b.StopTimer()
			a, receiver, closePair := benchmarkPair(b, tc.hybrid)
			defer closePair()
			payload := bytes.Repeat([]byte{0x5a}, 64*1024)
			buf := make([]byte, len(payload))
			_ = receiver.SetReadDeadline(time.Now().Add(12 * time.Second))
			sessionRoundTrip(b, a, receiver, payload, buf)
			_ = receiver.SetReadDeadline(time.Now().Add(time.Minute))
			b.SetBytes(int64(len(payload)))
			b.ReportAllocs()
			b.ResetTimer()
			b.StartTimer()
			for range b.N {
				sessionRoundTrip(b, a, receiver, payload, buf)
			}
			b.StopTimer()
		})
	}
}

func TestHybridRelayNoSessionKeys(t *testing.T) {
	policy := func(types.NodeID, bool, []byte) bool { return true }
	a, relay, b := newTestHybrid(t, policy), newTestHybrid(t, policy), newTestHybrid(t, policy)
	connectSessionNodes(a, relay)
	connectSessionNodes(relay, b)
	waitSessionPaths(t, a, b)
	if err := b.SetReadDeadline(time.Now().Add(12 * time.Second)); err != nil {
		t.Fatal(err)
	}
	payload := []byte("traffic through a relay")
	sessionRoundTrip(t, a, b, payload, make([]byte, len(payload)))
	if got := relay.Debug.GetSessions(); len(got) != 0 {
		t.Fatalf("relay created %d endpoint sessions", len(got))
	}
	if got := a.Debug.GetSessions(); len(got) != 1 || !got[0].Key.Equal(ed25519.PublicKey(b.LocalAddr().(types.Addr))) {
		t.Fatalf("sender session missing: %+v", got)
	}
	if got := b.Debug.GetSessions(); len(got) != 1 || !got[0].Key.Equal(ed25519.PublicKey(a.LocalAddr().(types.Addr))) {
		t.Fatalf("receiver session missing: %+v", got)
	}
}
