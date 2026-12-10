package network

import (
	"crypto/ed25519"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Arceliar/phony"
	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
)

func mldsaNode(t *testing.T, id routingBenchIdentity, options ...Option) *PacketConn {
	t.Helper()
	pc, err := NewPacketConn(nil, append(options, WithIdentity(id.identity))...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	return pc
}

func (pc *PacketConn) testRoot() (root types.NodeID, valid bool) {
	phony.Block(&pc.core.router, func() {
		var key publicKey
		key, _, valid = pc.core.router._getRootAndDists(pc.core.crypto.publicKey)
		root = types.NodeID(key)
	})
	return root, valid
}

// In the ring R-C-V-A-X-Y only V does not know the tree root R, as after a
// missed manifest. Losing the link R was learned over must leave V connected
// through its other neighbor.
func TestUnknownRootSurvivesNeighborLoss(t *testing.T) {
	ids := benchRoutingIdentities(t, 6, true)
	nodes := make([]*PacketConn, len(ids))
	for i, id := range ids {
		nodes[i] = mldsaNode(t, id, WithRoutingMembership(func(x types.NodeID) bool { return i != 2 || x != ids[0].id }, 0))
	}
	var sent atomic.Uint64
	connectRoutingBench(nodes[0], nodes[1], &sent)
	left, right := net.Pipe()
	go func() { _ = nodes[1].HandleConn(ed25519.PublicKey(ids[2].id[:]), left, 0) }()
	go func() { _ = nodes[2].HandleConn(ed25519.PublicKey(ids[1].id[:]), right, 0) }()
	for i := 2; i < len(nodes); i++ {
		connectRoutingBench(nodes[i], nodes[(i+1)%len(nodes)], &sent)
	}
	waitRoutingBenchRoot(t, nodes, ids[0].id, 20*time.Second)
	time.Sleep(4 * time.Second) // let announcements settle
	_ = left.Close()
	_ = right.Close()
	v, a := nodes[2], nodes[3]
	for deadline := time.Now().Add(15 * time.Second); ; {
		_, _ = v.WriteTo([]byte("x"), a.LocalAddr())
		_ = a.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		_, _, err := a.ReadFrom(make([]byte, 8))
		var neighbors int
		phony.Block(&v.core.router, func() { neighbors = len(v.core.router.peers) })
		if root, valid := v.testRoot(); err == nil && neighbors == 1 && valid && root == ids[0].id {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("node cut off although a neighbor is up")
		}
	}
}

// A remote member floods forged path notifications through an honest relay.
// The relay's own tree messages must keep their budget.
func TestNotifyFloodKeepsTree(t *testing.T) {
	ids := benchRoutingIdentities(t, 3, true) // relay and root, attacker, victim
	nodes := make([]*PacketConn, len(ids))
	for i, id := range ids {
		nodes[i] = mldsaNode(t, id, WithRouterRefresh(2*time.Second), WithRouterTimeout(5*time.Second))
	}
	relay, attacker, victim := nodes[0], nodes[1], nodes[2]
	var sent atomic.Uint64
	connectRoutingBench(relay, attacker, &sent)
	connectRoutingBench(relay, victim, &sent)
	waitRoutingBenchRoot(t, nodes, ids[0].id, 20*time.Second)
	hasPath := func() (ok bool) {
		phony.Block(&victim.core.router, func() {
			_, ok = victim.core.router.pathfinder.paths[publicKey(ids[1].id)]
		})
		return ok
	}
	for deadline := time.Now().Add(15 * time.Second); !hasPath(); time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no path to the attacker")
		}
		_, _ = victim.WriteTo([]byte("x"), attacker.LocalAddr())
	}
	var link *peer
	phony.Block(&attacker.core.router, func() {
		for p := range attacker.core.router.peers[publicKey(ids[0].id)] {
			link = p
		}
	})
	suite := ids[0].identity.Suite()
	junk := signature(make([]byte, suite.InlineKeySize()+suite.SignatureSize()))
	for end := time.Now().Add(12 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		var path []peerPort
		phony.Block(&relay.core.router, func() {
			_, p := relay.core.router._getRootAndPath(publicKey(ids[2].id))
			path = append(path, p...)
		})
		for range 60 {
			link.sendPathNotify(nil, &pathNotify{path: path, watermark: ^uint64(0), source: publicKey(ids[1].id), dest: publicKey(ids[2].id),
				info: pathNotifyInfo{seq: ^uint64(0), path: []peerPort{9, 9}, sig: junk}})
		}
		if root, valid := victim.testRoot(); !valid || root != ids[0].id {
			t.Fatal("victim fell off the tree")
		}
	}
	phony.Block(&victim.core.router, func() {
		for p := range victim.core.router.peers[publicKey(ids[0].id)] {
			p.routingWork.mu.Lock()
			if p.routingWork.pathVerify.at.IsZero() {
				t.Error("flood did not reach the victim")
			}
			p.routingWork.mu.Unlock()
		}
	})
}

// One node signs two announcements that differ only in the port and gives one
// to each of two neighbors. They must settle on the same one.
func TestAnnouncementPortTieSettles(t *testing.T) {
	ids := benchRoutingIdentities(t, 3, true)
	var signer crypto
	if err := signer.initIdentity(nil, ids[2].identity); err != nil {
		t.Fatal(err)
	}
	announce := func(port peerPort) *routerAnnounce {
		ann := &routerAnnounce{key: signer.publicKey, parent: signer.publicKey,
			routerSigRes: routerSigRes{routerSigReq: routerSigReq{seq: 5, nonce: 5}, port: port}}
		bs := ann.bytesForSig(ann.key, ann.parent)
		ann.psig, ann.sig = signer.sign(parentContext, bs), signer.sign(childContext, bs)
		return ann
	}
	a, b := mldsaNode(t, ids[0]), mldsaNode(t, ids[1])
	var sent atomic.Uint64
	connectRoutingBench(a, b, &sent)
	waitRoutingBenchRoot(t, []*PacketConn{a, b}, ids[0].id, 10*time.Second)
	time.Sleep(2 * time.Second)
	low, high := announce(1), announce(2)
	phony.Block(&a.core.router, func() { a.core.router._update(high) })
	phony.Block(&b.core.router, func() { b.core.router._update(low) })
	before := sent.Load()
	phony.Block(&a.core.router, func() {
		for p := range a.core.router.peers[b.core.crypto.publicKey] {
			p.sendAnnounce(&a.core.router, high)
		}
	})
	time.Sleep(time.Second)
	if n := sent.Load() - before; n > 100_000 {
		t.Fatalf("announcements bounce: %d bytes", n)
	}
	for _, node := range []*PacketConn{a, b} {
		phony.Block(&node.core.router, func() {
			if port := node.core.router.infos[signer.publicKey].port; port != 1 {
				t.Errorf("settled on port %d", port)
			}
		})
	}
}
