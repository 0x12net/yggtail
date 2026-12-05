package node

import (
	"crypto/ed25519"
	"encoding/hex"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/ext"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
)

func testKey(i int) ed25519.PublicKey {
	k := make(ed25519.PublicKey, ed25519.PublicKeySize)
	k[0], k[1], k[2] = 0xee, byte(i>>8), byte(i)
	return k
}

var allSubtypes = []byte{ext.ManifestHave, ext.ManifestGet, ext.ManifestData, ext.EndpointDigest,
	ext.EndpointGet, ext.EndpointRecords, ext.ObservedReq, ext.ObservedResp, ext.PunchOffer, ext.PunchAnswer}

func TestAllowExt(t *testing.T) {
	self, member, removed, stranger := testKey(1), testKey(2), testKey(3), testKey(4)
	n := &runtimeNode{self: hex.EncodeToString(self)}
	if n.allowExt(member, ext.ManifestHave) {
		t.Fatal("allowed before a view exists")
	}
	n.view.Store(&membership{members: map[string]manifest.Node{}})
	for _, sub := range allSubtypes {
		if got := n.allowExt(stranger, sub); got != ext.IsManifest(sub) {
			t.Fatalf("pending subtype %#x: %v", sub, got)
		}
	}
	n.view.Store(&membership{active: true, members: map[string]manifest.Node{
		n.self: {}, hex.EncodeToString(member): {},
	}})
	n.grace.Store(hex.EncodeToString(removed), time.Now().Add(10*time.Second))
	for _, sub := range allSubtypes {
		if !n.allowExt(member, sub) || n.allowExt(stranger, sub) || n.allowExt(self, sub) {
			t.Fatalf("active subtype %#x", sub)
		}
		if got := n.allowExt(removed, sub); got != (sub == ext.ManifestGet) {
			t.Fatalf("grace subtype %#x: %v", sub, got)
		}
	}
	n.grace.Store(hex.EncodeToString(removed), time.Now().Add(-time.Second))
	if n.allowExt(removed, ext.ManifestGet) {
		t.Fatal("expired grace still allowed")
	}
}

// Rejected ext messages return before GetPeers (n.core is nil) and never wait for n.mu.
func TestReceiveRejectsWithoutLock(t *testing.T) {
	n := &runtimeNode{self: hex.EncodeToString(testKey(0))}
	n.view.Store(&membership{active: true, members: map[string]manifest.Node{n.self: {}}})
	n.grace.Store(hex.EncodeToString(testKey(1)), time.Now().Add(10*time.Second))
	n.mu.Lock()
	defer n.mu.Unlock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range 10000 {
			for _, sub := range allSubtypes {
				if i == 1 && sub == ext.ManifestGet {
					continue // the grace exception proceeds to the link check
				}
				n.receive(testKey(i), sub, []byte("{}"))
			}
		}
		n.view.Store(&membership{members: map[string]manifest.Node{}})
		for i := range 10000 {
			for _, sub := range []byte{ext.EndpointDigest, ext.ObservedReq, ext.PunchOffer} {
				n.receive(testKey(i), sub, []byte("{}"))
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("receive blocked on n.mu for a rejected message")
	}
}
