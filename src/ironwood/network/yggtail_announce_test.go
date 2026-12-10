package network

import (
	"bufio"
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"net"
	"testing"

	"github.com/Arceliar/phony"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
)

// Randomized post-quantum signatures are independent valid proofs of the
// same announcement. Peers must settle without retransmitting that content.
func TestRandomizedAnnouncementProofsSettle(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	public := key.PublicKey()
	id := publicKey(sha256.Sum256(public.Bytes()))
	makeAnnouncement := func(seq, nonce uint64) routerAnnounce {
		ann := routerAnnounce{
			key: id, parent: id,
			routerSigRes: routerSigRes{routerSigReq: routerSigReq{seq: seq, nonce: nonce}},
		}
		content := ann.bytesForSig(id, id)
		proof := func(context string) signature {
			opts := &mldsa.Options{Context: context}
			sig, err := key.Sign(nil, content, opts)
			if err != nil {
				t.Fatal(err)
			}
			if err := mldsa.Verify(public, content, sig, opts); err != nil {
				t.Fatal(err)
			}
			return signature(string(public.Bytes()) + string(sig))
		}
		ann.sig = proof(childContext)
		ann.psig = proof(parentContext)
		return ann
	}

	a, b := makeAnnouncement(3, 17), makeAnnouncement(3, 17)
	if a.sig == b.sig || a.psig == b.psig {
		t.Fatal("randomized proofs unexpectedly identical")
	}
	stale := makeAnnouncement(2, 17)

	for _, pair := range [][2]routerAnnounce{{a, b}, {b, a}} {
		stored, received := pair[0], pair[1]
		c := new(core)
		identity, err := keys.NewMLDSA65Identity(key.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		if err := c.crypto.initIdentity(nil, identity); err != nil {
			t.Fatal(err)
		}
		configDefaults()(&c.config)
		remote, local := net.Pipe()
		defer remote.Close()
		defer local.Close()

		p := &peer{conn: local, key: publicKey{9}, peers: &peers{core: c}}
		p.monitor.peer = p
		p.writer.peer = p
		p.writer.wbuf = bufio.NewWriter(new(bytes.Buffer))
		r := &c.router
		r.core = c
		r.infos = map[publicKey]routerInfo{
			id: {parent: stored.parent, routerSigRes: stored.routerSigRes, sig: stored.sig},
		}
		r.sent = map[publicKey]map[publicKey]struct{}{p.key: {}}
		countWrites := func() uint64 {
			// Wait for any sendAnnounce actions to reach and run in the
			// writer actor before consulting its sequence counter.
			phony.Block(p, func() {})
			var count uint64
			phony.Block(&p.writer, func() { count = p.writer.seq })
			return count
		}

		phony.Block(r, func() { r._handleAnnounce(p, &received) })
		if countWrites() != 0 {
			t.Fatal("equivalent announcement was bounced back")
		}
		phony.Block(r, func() {
			if _, ok := r.sent[p.key][id]; !ok {
				t.Error("equivalent announcement was not marked as sent")
			}
			if r.infos[id].sig != stored.sig {
				t.Error("stored proof was replaced by another encoding")
			}
			r._handleAnnounce(p, &stale)
		})
		if countWrites() != 1 {
			t.Fatal("stale announcement did not receive the newer information")
		}
	}
}
