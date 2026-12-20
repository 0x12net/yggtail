package core

import (
	"crypto/tls"
	"net"
	"net/url"
	"testing"
	"time"
)

// yggtail: both ends of a tls link report the same observed-link ID, and two
// tls links between the same nodes report different ones (D-08).
func TestTLSObservedLinkID(t *testing.T) {
	a, b := newAuthCore(t), newAuthCore(t)
	u, _ := url.Parse("tls://127.0.0.1:0")
	la, err := a.Listen(u, "")
	require_NoError(t, err)
	la2, err := a.Listen(u, "")
	require_NoError(t, err)
	for _, l := range []*Listener{la, la2} {
		target, _ := url.Parse("tls://" + l.Addr().String())
		require_NoError(t, b.CallPeer(target, ""))
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		in, out := a.GetPeers(), b.GetPeers()
		// An inbound link reports Up as soon as it exists; its key and link
		// ID come after the metadata handshake.
		linked := func(p PeerInfo) bool { return p.Up && len(p.Key) > 0 }
		up := func(ps []PeerInfo) (n int) {
			for _, p := range ps {
				if linked(p) {
					n++
				}
			}
			return n
		}
		if up(in) == 2 && up(out) == 2 {
			ids := map[string]int{}
			for _, ps := range [][]PeerInfo{in, out} {
				for _, p := range ps {
					if !linked(p) {
						continue
					}
					if len(p.LinkID) != 32 {
						t.Fatalf("tls link without an observed-link ID: %+v", p)
					}
					ids[p.LinkID]++
				}
			}
			if len(ids) != 2 {
				t.Fatalf("link IDs %v, want two links seen the same from both ends", ids)
			}
			for id, n := range ids {
				if n != 2 {
					t.Fatalf("link ID %s seen %d times, want once from each end", id, n)
				}
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("tls links did not establish")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// yggtail: a tls connection whose handshake has not finished has no exporter
// and yields no ID, so its observed rows match no link.
func TestObservedLinkIDBeforeHandshake(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if id := observedLinkID(tls.Client(a, &tls.Config{InsecureSkipVerify: true})); id != "" {
		t.Fatalf("ID before handshake: %q", id)
	}
	if id := observedLinkID(a); id != "" {
		t.Fatalf("ID of a plain connection: %q", id)
	}
}
