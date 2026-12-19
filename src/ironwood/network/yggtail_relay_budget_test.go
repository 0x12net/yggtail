package network

import (
	"crypto/ed25519"
	"encoding/binary"
	"io"
	"testing"
	"time"

	"github.com/Arceliar/phony"
)

func routingFrame(kind wirePacketType, body []byte) []byte {
	frame := binary.AppendUvarint(nil, uint64(len(body)+1))
	frame = append(frame, byte(kind))
	return append(frame, body...)
}

// A member that floods its neighbor with relayed tree announcements and
// unverifiable path notifications is answered by removal (section 13): the
// flood may cost the neighbor that link, but it must not stop the node from
// taking the removing manifest, which arrives over a push connection of its
// own, and from closing the flooding link. So while the link's reader waits
// for tree credit the node's actors stay responsive, and closing the link
// ends it promptly.
func TestNeighborFloodLeavesNodeResponsive(t *testing.T) {
	ids := benchRoutingIdentities(t, 3, true) // victim, flooding neighbor, remote originator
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
	// A notification for the victim with a signature that cannot verify.
	suite := victim.core.crypto.identity.Suite()
	notify := pathNotify{source: phantom.publicKey, dest: victim.core.crypto.publicKey,
		info: pathNotifyInfo{seq: 1, path: []peerPort{1},
			sig: signature(make([]byte, suite.InlineKeySize()+suite.SignatureSize()))}}
	notifyBody, err := notify.encode(nil)
	if err != nil {
		t.Fatal(err)
	}
	local, remote := newDummyConn(nil, nil)
	defer local.Close()
	handled := make(chan struct{})
	go func() {
		defer close(handled)
		_ = victim.HandleConn(ed25519.PublicKey(ids[1].id[:]), local, 0)
	}()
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
	// Empty the tree budget, then queue about a second more of announcements
	// mixed with notifications, so the reader keeps waiting for credit.
	go func() {
		for credit() >= 2 {
			if _, err := remote.Write(routingFrame(wireProtoAnnounce, annBody)); err != nil {
				return
			}
		}
		var batch []byte
		for range routingVerifyRate / 2 {
			batch = append(batch, routingFrame(wireProtoAnnounce, annBody)...)
			batch = append(batch, routingFrame(wireProtoPathNotify, notifyBody)...)
		}
		_, _ = remote.Write(batch)
	}()
	for deadline := time.Now().Add(30 * time.Second); credit() >= 2; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the flood did not reach the budget")
		}
	}
	// The reader waits outside the actors: the router and the peers answer.
	for range 20 {
		start := time.Now()
		phony.Block(&victim.core.router, func() {})
		phony.Block(&victim.core.peers, func() {})
		if d := time.Since(start); d > 100*time.Millisecond {
			t.Fatalf("the node's actors waited %v behind the flood", d)
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Removal closes the flooding link; it ends within the queued second.
	start := time.Now()
	_ = local.Close()
	select {
	case <-handled:
		t.Logf("the flooding link ended %v after it was closed", time.Since(start))
	case <-time.After(5 * time.Second):
		t.Fatal("the flooding link outlived its closing")
	}
}
