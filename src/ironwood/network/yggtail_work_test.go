package network

import (
	"crypto/ed25519"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
)

func TestRoutingWorkIsolationAndRefill(t *testing.T) {
	now := time.Unix(1000, 0)
	work, other := new(routingWork), new(routingWork)
	p := peer{routingWork: work}
	// Relayed path messages must not use up the neighbor's tree budgets.
	for range pathSignBurst {
		if !p.allowPathSign(now) {
			t.Fatal("path sign budget exhausted early")
		}
	}
	for range pathVerifyBurst {
		if !p.allowPathVerify(now) {
			t.Fatal("path verify budget exhausted early")
		}
	}
	if p.allowPathSign(now) || p.allowPathVerify(now) {
		t.Fatal("path budgets are unbounded")
	}
	for range routingSignBurst {
		if !work.allowTreeWork(now, wireProtoSigReq) {
			t.Fatal("sign budget exhausted early")
		}
	}
	for range routingVerifyBurst / 2 {
		if !work.allowTreeWork(now, wireProtoAnnounce) {
			t.Fatal("verify budget exhausted early")
		}
	}
	for _, kind := range []wirePacketType{wireProtoSigReq, wireProtoSigRes, wireProtoAnnounce} {
		if work.allowTreeWork(now, kind) {
			t.Fatal("tree budgets are unbounded", kind)
		}
	}
	for _, kind := range []wirePacketType{wireProtoSigReq, wireProtoSigRes, wireProtoAnnounce} {
		if !other.allowTreeWork(now, kind) || !work.allowTreeWork(now.Add(time.Second), kind) {
			t.Fatal("other neighbor's budget consumed or no refill", kind)
		}
	}
	if !work.allowTreeWork(now, wireTraffic) {
		t.Fatal("traffic charged")
	}
	upstream := peer{}
	for range 2 * routingVerifyBurst {
		if !upstream.allowPathSign(now) || !upstream.allowPathVerify(now) {
			t.Fatal("upstream budget changed")
		}
		upstream.waitTreeWork(wireProtoAnnounce)
	}
}

// An announcement over budget is delayed, never dropped: the sender would not
// repeat it.
func TestTreeMessageWaitsForCredit(t *testing.T) {
	p := peer{routingWork: new(routingWork)}
	for p.routingWork.allowTreeWork(time.Now(), wireProtoAnnounce) {
	}
	done := make(chan struct{})
	go func() { p.waitTreeWork(wireProtoAnnounce); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("no credit after the refill")
	}
}

func TestRoutingWorkSharedOnReconnect(t *testing.T) {
	identity, err := keys.NewMLDSA65Identity(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	c := new(core)
	configDefaults()(&c.config)
	c.crypto.identity = identity
	c.pconn.closed = make(chan struct{})
	c.peers.init(c)
	peerID := publicKey{1}
	add := func() *peer {
		t.Helper()
		conn, remote := net.Pipe()
		t.Cleanup(func() { conn.Close(); remote.Close() })
		p, err := c.peers.addPeer(peerID, conn, 0)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	a, b := add(), add()
	if a.routingWork == nil || a.routingWork != b.routingWork {
		t.Fatal("parallel connections did not share budget")
	}
	now := time.Now()
	for range routingSignBurst {
		if !a.routingWork.allowTreeWork(now, wireProtoSigReq) {
			t.Fatal("quota denied early")
		}
	}
	for _, p := range []*peer{a, b} {
		if err := c.peers.removePeer(p); err != nil {
			t.Fatal(err)
		}
	}
	rejoined := add()
	if rejoined.routingWork != a.routingWork || rejoined.routingWork.allowTreeWork(now, wireProtoSigReq) {
		t.Fatal("reconnection reset exhausted budget")
	}
	if err := c.peers.removePeer(rejoined); err != nil {
		t.Fatal(err)
	}
}

func TestRoutingSizeRejectedBeforeBodyRead(t *testing.T) {
	identity, err := keys.NewMLDSA65Identity(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	pc, err := NewPacketConn(nil, WithIdentity(identity))
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	local, remote := net.Pipe()
	defer remote.Close()
	result := make(chan error, 1)
	go func() { result <- pc.HandleConn(ed25519.PublicKey(make([]byte, 32)), local, 0) }()
	// Supply only the encoded length and the kind. Waiting for the declared
	// body would block forever; the ML-DSA suite must reject it immediately.
	bodySize := routingMaxSize(identity.Suite(), wireProtoAnnounce) + 1
	prefix := binary.AppendUvarint(nil, uint64(bodySize+1))
	prefix = append(prefix, byte(wireProtoAnnounce))
	if err := remote.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := remote.Write(prefix); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		if err != types.ErrOversizedMessage {
			t.Fatalf("received %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("handler read oversized body")
	}
	if routingMaxSize(types.Ed25519Suite{}, wireProtoAnnounce) != 0 {
		t.Fatal("upstream size restriction changed")
	}
}

func TestRoutingPathHopLimit(t *testing.T) {
	identity, err := keys.NewMLDSA65Identity(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	c := new(core)
	c.crypto.identity = identity
	p := peer{peers: &peers{core: c}, routingWork: new(routingWork)}
	path := make([]peerPort, routingMaxPathHops+1)
	for i := range path {
		path[i] = 1
	}
	notify := pathNotify{path: path, info: pathNotifyInfo{sig: signature(make([]byte, identity.Suite().InlineKeySize()+identity.Suite().SignatureSize()))}}
	notify.source = publicKey(identity.ID())
	notify.info.sig = signature(string(identity.PublicBytes()) + string(make([]byte, identity.Suite().SignatureSize())))
	writer := peerWriter{peer: &p}
	encoded, _ := writer.linkPacket(&notify)
	body, err := encoded.encode(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !p.routingSizeOK(wireProtoPathNotify, len(body)) {
		t.Fatal("test exceeds byte cap instead of hop cap")
	}
	apply, err := p.prepareProofFrame(wireProtoPathNotify, body)
	if err != nil {
		t.Fatal(err)
	}
	if err := apply(); err != types.ErrOversizedMessage {
		t.Fatalf("oversized path: %v", err)
	}
}
