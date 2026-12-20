package node

import (
	"net"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
)

// outbound reports whether the node's core holds an outbound entry on u.
func outbound(n *runtimeNode, u string) bool {
	for _, p := range n.core.GetPeers() {
		if !p.Inbound && p.URI == u {
			return true
		}
	}
	return false
}

func awaitEntry(t *testing.T, n *runtimeNode, u string, want bool) {
	t.Helper()
	for end := time.Now().Add(3 * time.Second); outbound(n, u) != want; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("outbound entry on %s: want %v", u, want)
		}
	}
}

// A punch probe that ends removes the calls it added and only those, by
// their call ids. D-27: the probe's call fails (here: the test removes it),
// another caller dials the member on the same URI with the same pin, and
// the probe ends: the other call stays. The candidate never answers, so
// every call stays pending for the test's duration.
func TestProbeRemovesOnlyItsCalls(t *testing.T) {
	for _, failFirst := range []bool{false, true} {
		n := newLinkedFixture(t, 0).n
		if _, err := n.core.Listen(&url.URL{Scheme: "quic", Host: "127.0.0.1:0"}, ""); err != nil {
			t.Fatal(err)
		}
		for end := time.Now().Add(5 * time.Second); len(n.core.QUICTransports()) == 0; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal("no QUIC transport")
			}
		}
		key := strings.Repeat("ff", 32) // above n.self: the node is the client and dials
		members := map[string]manifest.Node{n.self: {}, key: {}}
		n.storeTestView(&membership{active: true, members: members})
		sink, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer sink.Close()
		ap := netip.MustParseAddrPort(sink.LocalAddr().String())
		transport := "quic://" + ap.String()
		pinned, _ := url.Parse(transport + "?key=" + key)

		n.mu.Lock()
		n.punchActive[key] = true
		n.mu.Unlock()
		go n.probePeer(key, 1, []netip.AddrPort{ap})
		awaitEntry(t, n, transport, true)
		if failFirst {
			if err := n.core.RemovePinnedCall(pinned, ""); err != nil {
				t.Fatal(err)
			}
			awaitEntry(t, n, transport, false)
			if _, err := n.core.Call(pinned, ""); err != nil {
				t.Fatal(err)
			}
		}
		delete(members, key) // the member leaves: the probe ends
		n.storeTestView(&membership{active: true, members: members})
		punchIdle(t, n, key)
		time.Sleep(100 * time.Millisecond)
		if outbound(n, transport) != failFirst {
			t.Fatalf("failFirst=%v: entry after the probe: %v", failFirst, outbound(n, transport))
		}
	}
}
