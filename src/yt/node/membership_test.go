package node

import (
	"slices"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/acl"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/ext"
)

// Invariant 20: a key removed from the manifest is refused new links at
// once, may fetch the manifest during the 10 s grace, and its links are
// closed by the tick when the grace ends. Other members keep theirs.
func TestTickClosesRemovedKeyAfterGrace(t *testing.T) {
	t.Parallel()
	f := newLinkedFixture(t, 2)
	n := f.n
	kept, removed := f.peers[0], f.peers[1]
	before := time.Now()
	f.accept(t, f.sign(t, 2, f.self, kept.id))
	if n.allowKey(removed.bytes(), true) || n.allowKey(removed.bytes(), false) {
		t.Fatal("removed key may still link")
	}
	if !n.allowExt(removed.bytes(), ext.ManifestGet) || n.allowExt(removed.bytes(), ext.ManifestHave) || n.allowExt(removed.bytes(), ext.EndpointDigest) {
		t.Fatal("grace allows other than ManifestGet")
	}
	until, ok := n.grace.Load(removed.key())
	if !ok || until.(time.Time).Before(before.Add(10*time.Second)) || until.(time.Time).After(time.Now().Add(10*time.Second)) {
		t.Fatalf("grace %v, want 10 s from the acceptance", until)
	}
	if _, ok := n.grace.Load(kept.key()); ok {
		t.Fatal("grace for a key that stays")
	}
	keptLinks := linkIDs(n, kept.bytes())
	n.tick(before.Add(9 * time.Second))
	if len(linkIDs(n, removed.bytes())) == 0 {
		t.Fatal("link closed during the grace")
	}
	n.tick(until.(time.Time))
	waitLinks(t, n, removed.bytes(), "removed key still linked after the grace", func(ids []string) bool { return len(ids) == 0 })
	if _, ok := n.grace.Load(removed.key()); ok || n.allowExt(removed.bytes(), ext.ManifestGet) {
		t.Fatal("grace not ended")
	}
	if !slices.Equal(linkIDs(n, kept.bytes()), keptLinks) {
		t.Fatal("the remaining member lost its link")
	}
	// The node's persistent dial to the removed key is refused by KeyFilter.
	time.Sleep(time.Second)
	if ids := linkIDs(n, removed.bytes()); len(ids) != 0 {
		t.Fatal("removed key linked again:", ids)
	}
}

// Invariants 19 and 20: a node removed from the manifest gates packets and
// closes every link at once, grants no grace, refuses inbound links and
// takes only manifest gossip; the service worker brings tun down before
// the deny-all table goes in.
func TestApplyActiveToPending(t *testing.T) {
	t.Parallel()
	f := newLinkedFixture(t, 1)
	n := f.n
	peer := f.peers[0]
	n.firewall = &acl.Firewall{ID: n.id, Interface: n.tunName(), Self: n.self}
	(&fakeFirewall{}).install(n.firewall)
	dev := &fakeTun{readErr: make(chan error, 1)}
	n.device.Store(&tunDevice{dev})
	if err := n.syncServices(); err != nil || n.packets.blocked || n.aclError != "" {
		t.Fatalf("active start: %v %q", err, n.aclError)
	}
	denyAll, _ := n.firewall.Script(nil)
	nft := newHungNft(n.firewall)
	startWorker(t, n)
	n.grace.Store(peer.key(), time.Now().Add(time.Hour))
	old := linkIDs(n, peer.bytes())
	if len(old) == 0 {
		t.Fatal("no link")
	}
	f.accept(t, f.sign(t, 2, peer.id))
	if n.view.Load().active || !gated(n) {
		t.Fatal("packets pass after leaving active")
	}
	if _, ok := n.grace.Load(peer.key()); ok {
		t.Fatal("a pending node keeps a grace")
	}
	if n.allowKey(peer.bytes(), true) || !n.allowKey(peer.bytes(), false) {
		t.Fatal("pending: inbound links accepted or members not dialed")
	}
	if n.allowExt(peer.bytes(), ext.EndpointDigest) || n.allowExt(peer.bytes(), ext.PunchOffer) || !n.allowExt(peer.bytes(), ext.ManifestHave) {
		t.Fatal("pending: ext beyond manifest gossip")
	}
	select {
	case <-nft.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("service worker did not act within 10 s")
	}
	// Tun is already down while the table is being replaced.
	if !dev.isClosed() || n.device.Load() != nil {
		t.Fatal("tun open while the deny-all table is installed")
	}
	nft.mu.Lock()
	script := nft.scripts[len(nft.scripts)-1]
	nft.mu.Unlock()
	if script != denyAll {
		t.Fatalf("pending installs\n%s", script)
	}
	close(nft.release)
	settled(t, n)
	// Every link that existed is closed (members may be dialed again).
	waitLinks(t, n, peer.bytes(), "links of the active node not closed", func(ids []string) bool {
		return !slices.ContainsFunc(ids, func(id string) bool { return slices.Contains(old, id) })
	})
}

// gated reads the packet gate under its lock (the worker may write it).
func gated(n *runtimeNode) bool {
	n.packets.mu.RLock()
	defer n.packets.mu.RUnlock()
	return n.packets.blocked
}
