package network

import (
	"crypto/ed25519"
	"encoding/binary"
	"io"
	"os"
	"testing"
	"time"

	"github.com/Arceliar/phony"
)

// knownDefect skips a test that demonstrates a reported defect. The test
// asserts the desired behavior, so it fails while the defect is open. Run it
// with YGGTAIL_KNOWN_DEFECTS=1 to see the failure.
func knownDefect(t *testing.T, text string) {
	t.Helper()
	if os.Getenv("YGGTAIL_KNOWN_DEFECTS") != "1" {
		t.Skip("known defect, " + text)
	}
}

func routingFrame(kind wirePacketType, body []byte) []byte {
	frame := binary.AppendUvarint(nil, uint64(len(body)+1))
	frame = append(frame, byte(kind))
	return append(frame, body...)
}

func writeRoutingFrame(w io.Writer, kind wirePacketType, body []byte) error {
	_, err := w.Write(routingFrame(kind, body))
	return err
}

// A neighbor relays announcements that a remote node originated. They are
// charged to the neighbor's own tree budget, so a flood of them both takes the
// neighbor's tree credit and stalls the reader of its link, which delays the
// traffic frames behind the flood.
func TestRelayedAnnouncementsSpareNeighborTreeBudget(t *testing.T) {
	knownDefect(t, "S-05: relayed tree announcements are charged to the delivering neighbor and the link reader waits for credit")
	ids := benchRoutingIdentities(t, 3, true) // victim, neighbor, remote originator
	victim := mldsaNode(t, ids[0])
	var phantom crypto
	if err := phantom.initIdentity(nil, ids[2].identity); err != nil {
		t.Fatal(err)
	}
	// One self-rooted announcement of the remote originator. Repeating it is
	// enough: the budget is charged before any duplicate is recognized.
	ann := routerAnnounce{key: phantom.publicKey, parent: phantom.publicKey,
		routerSigRes: routerSigRes{routerSigReq: routerSigReq{seq: 1, nonce: 1}, port: 0}}
	bs := ann.bytesForSig(ann.key, ann.parent)
	ann.psig = "\x00" + phantom.sign(parentContext, bs)
	ann.sig = "\x00" + phantom.sign(childContext, bs)
	annBody, err := ann.encode(nil)
	if err != nil {
		t.Fatal(err)
	}
	local, remote := newDummyConn(nil, nil)
	defer local.Close()
	go func() { _ = victim.HandleConn(ed25519.PublicKey(ids[1].id[:]), local, 0) }()
	go func() { _, _ = io.Copy(io.Discard, remote) }() // drain the victim's own messages
	var work *routingWork
	for deadline := time.Now().Add(10 * time.Second); work == nil; time.Sleep(time.Millisecond) {
		phony.Block(&victim.core.peers, func() { work = victim.core.peers.routingWork[publicKey(ids[1].id)] })
		if time.Now().After(deadline) {
			t.Fatal("the link did not come up")
		}
	}
	credit := func() int64 {
		work.mu.Lock()
		defer work.mu.Unlock()
		return work.verify.credit / int64(time.Second)
	}
	// Send relayed announcements until the neighbor's tree verify budget runs
	// out, then enough more to keep the reader waiting for about a second.
	relayed := 0
	ownTree := false
	for deadline := time.Now().Add(30 * time.Second); ; relayed++ {
		if err := writeRoutingFrame(remote, wireProtoAnnounce, annBody); err != nil {
			t.Fatal(err)
		}
		if relayed > 0 && credit() < 2 {
			// The neighbor's own announcement costs two verifications too.
			ownTree = work.allowTreeWork(time.Now(), wireProtoAnnounce)
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the announcements did not reach the budget")
		}
	}
	t.Logf("relayed announcements until the budget was empty: %d", relayed)
	if !ownTree {
		t.Error("relayed announcements consumed the neighbor's own tree budget")
	}
	// A traffic frame behind the flood must not wait for routing credit. It
	// travels in the same write, so it is already in the reader's buffer.
	tr := traffic{source: publicKey(ids[2].id), dest: victim.core.crypto.publicKey, payload: []byte("payload")}
	body, err := tr.encode(nil)
	if err != nil {
		t.Fatal(err)
	}
	const extra = routingVerifyRate / 2 // about one second of waiting
	batch := make([]byte, 0, extra*(len(annBody)+8)+len(body)+8)
	for range extra {
		batch = append(batch, routingFrame(wireProtoAnnounce, annBody)...)
	}
	batch = append(batch, routingFrame(wireTraffic, body)...)
	start := time.Now()
	go func() { _, _ = remote.Write(batch) }()
	buf := make([]byte, len(tr.payload))
	if err := victim.SetReadDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := victim.ReadFrom(buf); err != nil {
		t.Fatal(err)
	}
	delay := time.Since(start)
	t.Logf("traffic frame behind %d relayed announcements was delayed by %v", relayed+extra, delay)
	if delay > 250*time.Millisecond {
		t.Errorf("traffic waited for the routing budget of relayed announcements: %v", delay)
	}
}

// Only the destination of a pathNotify verifies it, and the delivering
// neighbor is charged before the signature is checked. A remote node that
// floods unverifiable notifications through a neighbor therefore stops the
// honest notifications that arrive over the same neighbor.
func TestNotifyFloodKeepsHonestNotifies(t *testing.T) {
	knownDefect(t, "S-06: a pathNotify flood charges the delivering neighbor before the signature check, so honest notifications over that neighbor are dropped")
	ids := benchRoutingIdentities(t, 3, true) // victim, neighbor, path source
	var c core
	configDefaults()(&c.config)
	if err := c.crypto.initIdentity(nil, ids[0].identity); err != nil {
		t.Fatal(err)
	}
	var source crypto
	if err := source.initIdentity(nil, ids[2].identity); err != nil {
		t.Fatal(err)
	}
	c.pconn.closed = make(chan struct{})
	c.peers.init(&c)
	c.router.init(&c)
	t.Cleanup(func() { phony.Block(&c.router, c.router._shutdown) })
	local, _ := newDummyConn(nil, nil) // the fixture calls the handler directly
	t.Cleanup(func() { _ = local.Close() })
	p, err := c.peers.addPeer(publicKey(ids[1].id), local, 0)
	if err != nil {
		t.Fatal(err)
	}
	pf := &c.router.pathfinder
	key := source.publicKey
	timer := time.AfterFunc(time.Hour, func() {})
	t.Cleanup(func() { timer.Stop() })
	phony.Block(&c.router, func() {
		pf.paths[key] = pathInfo{path: []peerPort{1}, seq: 1, timer: timer}
	})
	suite := c.crypto.identity.Suite()
	junk := signature(make([]byte, suite.InlineKeySize()+suite.SignatureSize()))
	notify := func(seq uint64, sig signature, path []peerPort) *pathNotify {
		return &pathNotify{watermark: 0, source: key, dest: c.crypto.publicKey,
			info: pathNotifyInfo{seq: seq, path: path, sig: sig}}
	}
	// Control: with the budget intact the honest notification is accepted.
	first := notify(500, "", []peerPort{3})
	first.info.sign(&source)
	phony.Block(&c.router, func() { pf._handleNotify(p, p.key, first) })
	phony.Block(&c.router, func() {
		if seq := pf.paths[key].seq; seq != first.info.seq {
			t.Fatalf("the fixture rejects an honest notification: stored sequence %d", seq)
		}
	})
	// The flood arrives over the neighbor with rising sequence numbers and
	// unverifiable signatures.
	flood := 0
	start := time.Now()
	phony.Block(&c.router, func() {
		for seq := uint64(501); seq < 501+2*pathVerifyBurst; seq++ {
			pf._handleNotify(p, p.key, notify(seq, junk, []peerPort{2}))
			flood++
		}
	})
	t.Logf("unverifiable notifications accepted for charging: %d in %v", flood, time.Since(start))
	// An honest notification of the same source over the same neighbor.
	honest := notify(1_000_000, "", []peerPort{3})
	honest.info.sign(&source)
	phony.Block(&c.router, func() { pf._handleNotify(p, p.key, honest) })
	var seq uint64
	phony.Block(&c.router, func() { seq = pf.paths[key].seq })
	if seq != honest.info.seq {
		t.Errorf("the flood dropped the honest notification: stored sequence %d", seq)
	}
}
