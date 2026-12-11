package network

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/Arceliar/phony"
	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
)

func linkKeyFixture(t testing.TB) (*peer, routerAnnounce) {
	return linkKeyFixtureSuite(t, true)
}

func linkKeyFixtureSuite(t testing.TB, pq bool) (*peer, routerAnnounce) {
	ids := benchRoutingIdentities(t, 2, pq)
	var c core
	configDefaults()(&c.config)
	var parent crypto
	if err := c.crypto.initIdentity(nil, ids[0].identity); err != nil {
		t.Fatal(err)
	}
	if err := parent.initIdentity(nil, ids[1].identity); err != nil {
		t.Fatal(err)
	}
	ann := routerAnnounce{key: c.crypto.publicKey, parent: parent.publicKey}
	ann.port = 1
	msg := ann.bytesForSig(ann.key, ann.parent)
	ann.psig = parent.sign(parentContext, msg)
	ann.sig = c.crypto.sign(childContext, msg)
	p := &peer{peers: &peers{core: &c}, key: parent.publicKey, routingWork: new(routingWork)}
	p.writer.peer = p
	return p, ann
}

func TestLinkProofTable(t *testing.T) {
	p, ann := linkKeyFixture(t)
	cold, pending := p.writer.linkPacket(&ann)
	body, _ := cold.encode(nil)
	if _, err := p.prepareProofFrame(wireProtoAnnounce, body); err != nil {
		t.Fatal(err)
	}
	if len(p.proofs.keys) != 2 || len(p.writer.sentKeys) != 0 {
		t.Fatal("incorrect staged keys")
	}
	p.writer.commitKeys(pending)
	warm, _ := p.writer.linkPacket(&ann)
	compact, _ := warm.encode(nil)
	if cold.size()-warm.size() != 3904 || ann.size()-warm.size() != 3902 {
		t.Fatal("incorrect announcement savings")
	}
	var got routerAnnounce
	if err := got.decode(compact, &p.proofs); err != nil || !got.check(p.proofs.suite) {
		t.Fatal("referenced proofs failed verification", err)
	}
	other, _ := linkKeyFixture(t)
	if _, err := other.prepareProofFrame(wireProtoAnnounce, compact); err == nil {
		t.Fatal("reconnect retained received keys")
	}
	first, _ := other.writer.linkPacket(&ann)
	again, _ := first.encode(nil)
	if !bytes.Equal(again, body) {
		t.Fatal("reconnect retained sent keys")
	}
	if _, err := other.prepareProofFrame(wireProtoAnnounce, again); err != nil {
		t.Fatal(err)
	}
	if other.proofs.keys[ann.key] != p.proofs.keys[ann.key] {
		t.Fatal("duplicate public key storage")
	}
}

// Ed25519 links keep the upstream proof encoding: no form byte, no table.
func TestLinkProofEd25519Unchanged(t *testing.T) {
	p, ann := linkKeyFixtureSuite(t, false)
	parentID := ann.parent
	res := ann.routerSigRes
	notify := pathNotify{source: p.peers.core.crypto.publicKey, info: pathNotifyInfo{seq: 7, path: []peerPort{1, 2}}}
	notify.info.sign(&p.peers.core.crypto)
	for _, tc := range []struct {
		kind   wirePacketType
		data   wireEncodeable
		signer publicKey
	}{
		{wireProtoAnnounce, &ann, publicKey{}},
		{wireProtoSigRes, &res, parentID},
		{wireProtoPathNotify, &notify, publicKey{}},
	} {
		encoded, pending := p.writer.linkPacket(tc.data)
		if encoded != tc.data || pending.count != 0 {
			t.Fatalf("type %d: Ed25519 frame rewritten", tc.kind)
		}
		want, _ := tc.data.encode(nil)
		if len(want) != tc.data.size() {
			t.Fatalf("type %d: size mismatch", tc.kind)
		}
		reader := proofReader{suite: p.peers.core.crypto.identity.Suite()}
		var again []byte
		switch tc.kind {
		case wireProtoAnnounce:
			var m routerAnnounce
			if err := m.decode(want, &reader); err != nil || !m.check(reader.suite) {
				t.Fatal("announcement", err)
			}
			again, _ = m.encode(nil)
		case wireProtoSigRes:
			var m routerSigRes
			if err := m.decode(want, &reader, tc.signer); err != nil {
				t.Fatal("signature response", err)
			}
			again, _ = m.encode(nil)
		default:
			var m pathNotify
			if err := m.decode(want, &reader); err != nil || !m.check(reader.suite) {
				t.Fatal("path notification", err)
			}
			again, _ = m.encode(nil)
		}
		if !bytes.Equal(again, want) || len(reader.keys) != 0 {
			t.Fatalf("type %d: Ed25519 decode changed the encoding", tc.kind)
		}
	}
	// 64-byte signatures, no form byte: the announcement is two keys, the
	// signature request fields, the port and two raw signatures.
	wire, _ := ann.encode(nil)
	if want := 32 + 32 + ann.routerSigReq.size() + wireSizeUint(uint64(ann.port)) + 64 + 64; len(wire) != want {
		t.Fatalf("announcement size %d, upstream %d", len(wire), want)
	}
}

func TestLinkProofCap(t *testing.T) {
	p, ann := linkKeyFixture(t)
	p.writer.sentKeys = make(map[publicKey]struct{})
	// Fill both tables to one slot short, then introduce two distinct keys.
	var reader proofReader
	reader.suite = p.peers.core.crypto.identity.Suite()
	for i := range linkKeyLimit - 1 {
		key := make([]byte, reader.suite.InlineKeySize())
		binary.BigEndian.PutUint64(key, uint64(i))
		id, _ := reader.suite.ID(key)
		p.writer.sentKeys[publicKey(id)] = struct{}{}
		inline := append([]byte{0}, key...)
		inline = append(inline, make([]byte, reader.suite.SignatureSize())...)
		var proof signature
		if !reader.chop(&proof, &inline, publicKey(id)) {
			t.Fatal(i)
		}
	}
	for i := range 3 {
		data, pending := p.writer.linkPacket(&ann)
		wire, _ := data.encode(nil)
		var decoded routerAnnounce
		if err := decoded.decode(wire, &reader); err != nil || !decoded.check(reader.suite) {
			t.Fatal(i, err)
		}
		p.writer.commitKeys(pending)
		if len(reader.keys) != linkKeyLimit || len(p.writer.sentKeys) != linkKeyLimit {
			t.Fatal("cap disagrees")
		}
		if _, ok := reader.keys[ann.key]; ok {
			t.Fatal("cached the second signer past the cap")
		}
	}
}

func TestDroppedFrameLeavesKeyUnsent(t *testing.T) {
	p, ann := linkKeyFixture(t)
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	p.conn = a
	p.monitor.peer = p
	p.writer.wbuf = bufio.NewWriter(a)
	p.peers.core.config.peerMaxMessageSize = 1
	p.writer.sendPacket(wireProtoAnnounce, &ann, nil)
	phony.Block(&p.writer, func() {
		if len(p.writer.sentKeys) != 0 {
			t.Error("dropped announcement committed a key")
		}
	})
}

func TestLinkKeyProtocolErrorClosesConnection(t *testing.T) {
	for _, form := range []byte{0, 1, 2} {
		p, ann := linkKeyFixture(t)
		pc, err := NewPacketConn(nil, WithIdentity(p.peers.core.crypto.identity))
		if err != nil {
			t.Fatal(err)
		}
		local, remote := net.Pipe()
		done := make(chan error, 1)
		go func() { done <- pc.HandleConn(ann.parent[:], local, 0) }()
		go func() { _, _ = io.Copy(io.Discard, remote) }()
		payload := append([]byte{byte(wireProtoSigRes), 0, 0, 0, form}, make([]byte, 3309)...)
		if form == 0 {
			payload = append(payload, make([]byte, 1952)...)
		}
		frame := binary.AppendUvarint(nil, uint64(len(payload)))
		if _, err := remote.Write(append(frame, payload...)); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			if err != types.ErrDecode {
				t.Fatal(err)
			}
		case <-time.After(time.Second):
			t.Fatal("link stayed open")
		}
		remote.Close()
		pc.Close()
	}
}

func FuzzLinkProofAnnouncement(f *testing.F) {
	p, ann := linkKeyFixture(f)
	cold, pending := p.writer.linkPacket(&ann)
	wire, _ := cold.encode(nil)
	f.Add(wire)
	p.writer.commitKeys(pending)
	warm, _ := p.writer.linkPacket(&ann)
	wire, _ = warm.encode(nil)
	f.Add(wire)
	f.Fuzz(func(t *testing.T, body []byte) {
		r := proofReader{suite: p.peers.core.crypto.identity.Suite()}
		var got routerAnnounce
		_ = got.decode(body, &r)
	})
}

func TestLinkKeysSurviveBudgetWaitAndQuotaRejection(t *testing.T) {
	p, ann := linkKeyFixture(t)
	c := p.peers.core
	// The receiving router is neither signer. Its neighbor's one nonmember
	// slot is already occupied by a different route.
	c.crypto.publicKey = publicKey{42}
	r := &c.router
	r.core = c
	r.quota.init(func(types.NodeID) bool { return false }, 1)
	r.quota.record(publicKey{99}, p.key)
	r.peers = map[publicKey]map[*peer]struct{}{p.key: {p: {}}}
	r.sent = map[publicKey]map[publicKey]struct{}{p.key: {}}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	p.conn = a
	p.monitor.peer = p
	p.done = make(chan struct{})
	// Suppress keepalives in this isolated receiver fixture.
	close(p.done)
	p.routingWork.verify.at = time.Now().Add(time.Minute)
	data, pending := p.writer.linkPacket(&ann)
	body, _ := data.encode(nil)
	result := make(chan error, 1)
	go func() { result <- p.receiveFrame(append([]byte{byte(wireProtoAnnounce)}, body...)) }()
	defer func() {
		p.routingWork.mu.Lock()
		p.routingWork.verify = routingBucket{}
		p.routingWork.mu.Unlock()
	}()
	deadline := time.Now().Add(time.Second)
	for {
		var stored bool
		phony.Block(p, func() { stored = len(p.proofs.keys) == 2 })
		if stored {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("keys not stored before budget wait")
		}
		time.Sleep(time.Millisecond)
	}
	select {
	case err := <-result:
		t.Fatalf("budget did not delay frame: %v", err)
	default:
	}
	p.routingWork.mu.Lock()
	p.routingWork.verify = routingBucket{}
	p.routingWork.mu.Unlock()
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	p.writer.commitKeys(pending)
	warm, _ := p.writer.linkPacket(&ann)
	compact, _ := warm.encode(nil)
	if err := p.receiveFrame(append([]byte{byte(wireProtoAnnounce)}, compact...)); err != nil {
		t.Fatal("reference after rejection", err)
	}
	phony.Block(r, func() {
		if _, ok := r.infos[ann.key]; ok || r.quota.canStore(r, ann.key, p.key) {
			t.Error("quota did not reject announcement")
		}
	})
}
