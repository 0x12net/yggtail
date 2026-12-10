package hybrid

import (
	"bytes"
	"crypto/ed25519"
	"sync"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
)

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) read() time.Time     { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *testClock) add(d time.Duration) { c.mu.Lock(); c.now = c.now.Add(d); c.mu.Unlock() }

func managerIdentity(t *testing.T, n byte) types.NodeIdentity {
	t.Helper()
	id, err := types.NewEd25519Identity(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	return id
}
func waitManager(t *testing.T, predicate func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !predicate() {
		if time.Now().After(deadline) {
			t.Fatal("manager operation did not complete")
		}
		time.Sleep(time.Millisecond)
	}
}
func receivePayload(t *testing.T, ch chan []byte, want string) {
	t.Helper()
	select {
	case got := <-ch:
		if string(got) != want {
			t.Fatalf("payload %q, expected %q", got, want)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("missing payload %q", want)
	}
}

type managerPair struct {
	a, b         *Manager
	clock        *testClock
	aID, bID     types.NodeID
	aRecv, bRecv chan []byte
	mu           sync.Mutex
	drop         func(from types.NodeID, p []byte) bool
}

func newManagerPair(t *testing.T) *managerPair {
	t.Helper()
	p := &managerPair{clock: &testClock{now: time.Unix(1000, 0)}, aRecv: make(chan []byte, 32), bRecv: make(chan []byte, 32)}
	ka, kb := managerIdentity(t, 1), managerIdentity(t, 2)
	p.aID, _ = ka.Suite().ID(ka.PublicBytes())
	p.bID, _ = kb.Suite().ID(kb.PublicBytes())
	policy := func(types.NodeID, bool, []byte) bool { return true }
	forward := func(from types.NodeID, pkt []byte) {
		p.mu.Lock()
		drop := p.drop != nil && p.drop(from, pkt)
		target := p.b
		if from == p.bID {
			target = p.a
		}
		p.mu.Unlock()
		if !drop && target != nil {
			target.Receive(from, pkt)
		}
	}
	p.a = NewManager(ka, policy, func(_ types.NodeID, pkt []byte) { forward(p.aID, pkt) }, func(_ types.NodeID, data []byte) { p.aRecv <- bytes.Clone(data) })
	p.b = NewManager(kb, policy, func(_ types.NodeID, pkt []byte) { forward(p.bID, pkt) }, func(_ types.NodeID, data []byte) { p.bRecv <- bytes.Clone(data) })
	for _, m := range []*Manager{p.a, p.b} {
		m.mu.Lock()
		m.now = p.clock.read
		m.mu.Unlock()
	}
	t.Cleanup(func() { p.a.Close(); p.b.Close() })
	return p
}
func (p *managerPair) setDrop(f func(types.NodeID, []byte) bool) {
	p.mu.Lock()
	p.drop = f
	p.mu.Unlock()
}
func (p *managerPair) tick(d time.Duration) {
	p.clock.add(d)
	for _, m := range []*Manager{p.a, p.b} {
		m.mu.Lock()
		out := m.advanceAll(m.now())
		m.dispatch()
		m.mu.Unlock()
		m.output(out)
	}
}
func (m *Manager) testEpoch(id types.NodeID) EpochID {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p := m.peers[id]; p != nil && p.epochs.Current != nil {
		return p.epochs.Current.ID
	}
	return EpochID{}
}
func TestManagerSetupDataAndRekey(t *testing.T) {
	p := newManagerPair(t)
	if !p.a.Write(p.bID, []byte("first")) {
		t.Fatal("write denied")
	}
	receivePayload(t, p.bRecv, "first")
	old := p.a.testEpoch(p.bID)
	if old == (EpochID{}) || old != p.b.testEpoch(p.aID) {
		t.Fatal("unequal epoch")
	}
	if !p.b.Write(p.aID, []byte("back")) {
		t.Fatal("write denied")
	}
	receivePayload(t, p.aRecv, "back")
	// Force the soft limit while retaining a recently active session.
	p.a.mu.Lock()
	p.a.peers[p.bID].epochs.Current.send.next = softPackets
	p.a.mu.Unlock()
	p.tick(time.Millisecond)
	waitManager(t, func() bool {
		now := p.a.testEpoch(p.bID)
		return now != (EpochID{}) && now != old && now == p.b.testEpoch(p.aID)
	})
	if !p.a.Write(p.bID, []byte("rekeyed")) {
		t.Fatal("write denied")
	}
	receivePayload(t, p.bRecv, "rekeyed")
}
func TestManagerImplicitAck(t *testing.T) {
	p := newManagerPair(t)
	p.setDrop(func(from types.NodeID, packet []byte) bool { return from == p.bID && packet[1] == ackType })
	if !p.a.Write(p.bID, []byte("pending")) {
		t.Fatal("write denied")
	}
	waitManager(t, func() bool { return p.b.testEpoch(p.aID) != (EpochID{}) })
	if p.a.testEpoch(p.bID) != (EpochID{}) {
		t.Fatal("initiator unexpectedly confirmed")
	}
	if !p.b.Write(p.aID, []byte("first responder data")) {
		t.Fatal("responder write")
	}
	receivePayload(t, p.aRecv, "first responder data")
	receivePayload(t, p.bRecv, "pending")
	if p.a.testEpoch(p.bID) != p.b.testEpoch(p.aID) {
		t.Fatal("implicit ack did not promote")
	}
}
func TestManagerLostAckRetry(t *testing.T) {
	p := newManagerPair(t)
	first := true
	p.setDrop(func(from types.NodeID, packet []byte) bool {
		if from == p.bID && packet[1] == ackType && first {
			first = false
			return true
		}
		return false
	})
	if !p.a.Write(p.bID, []byte("retry")) {
		t.Fatal("write denied")
	}
	waitManager(t, func() bool { return p.b.testEpoch(p.aID) != (EpochID{}) })
	p.tick(250 * time.Millisecond)
	receivePayload(t, p.bRecv, "retry")
}
func TestManagerOneWayKeepalive(t *testing.T) {
	p := newManagerPair(t)
	if !p.a.Write(p.bID, []byte("a")) {
		t.Fatal("write denied")
	}
	receivePayload(t, p.bRecv, "a")
	old := p.a.testEpoch(p.bID)
	for i := 0; i < 5; i++ {
		p.tick(10 * time.Second)
		if !p.a.Write(p.bID, []byte("a")) {
			t.Fatal("write denied")
		}
		receivePayload(t, p.bRecv, "a")
		if p.a.testEpoch(p.bID) != old {
			t.Fatal("unexpected setup")
		}
	}
	select {
	case <-p.aRecv:
		t.Fatal("keepalive delivered")
	default:
	}
}

func TestManagerDetachedPeerAfterWriteAdmission(t *testing.T) {
	local, remote := managerIdentity(t, 1), managerIdentity(t, 2)
	id, _ := remote.Suite().ID(remote.PublicBytes())
	var calls int
	m := NewManager(local, func(types.NodeID, bool, []byte) bool {
		calls++
		return calls <= 2
	}, func(types.NodeID, []byte) { t.Error("unexpected wire output") }, func(types.NodeID, []byte) {})
	defer m.Close()
	if m.Write(id, []byte("revoked")) {
		t.Fatal("accepted detached peer write")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.peers[id] != nil || m.pending != 0 || len(m.limits.candidates) != 0 {
		t.Fatal("detached state retained")
	}
}

func TestManagerEmissionRechecksPayload(t *testing.T) {
	local, remote := managerIdentity(t, 1), managerIdentity(t, 2)
	id, _ := remote.Suite().ID(remote.PublicBytes())
	m := NewManager(local, func(_ types.NodeID, _ bool, plain []byte) bool { return plain == nil },
		func(types.NodeID, []byte) { t.Error("revoked plaintext escaped") }, func(types.NodeID, []byte) {})
	defer m.Close()
	plain := []byte("revoked")
	m.output([]emission{{id: id, packet: []byte("sealed"), plain: plain}})
	if !bytes.Equal(plain, make([]byte, len(plain))) {
		t.Fatal("plaintext emission not erased")
	}
}

func TestManagerGossipAcrossIdleCycles(t *testing.T) {
	p := newManagerPair(t)
	if !p.a.Write(p.bID, []byte("gossip")) {
		t.Fatal("write denied")
	}
	receivePayload(t, p.bRecv, "gossip")
	old := p.a.testEpoch(p.bID)
	for i := 0; i < 4; i++ {
		p.tick(10 * time.Second)
		p.tick(60 * time.Second)
		if !p.a.Write(p.bID, []byte("gossip")) {
			t.Fatal("write denied")
		}
		receivePayload(t, p.bRecv, "gossip")
		if p.a.testEpoch(p.bID) != old {
			t.Fatal("gossip triggered new setup")
		}
	}
}

func TestManagerSimultaneousSetup(t *testing.T) {
	p := newManagerPair(t)
	// Ensure both initiation attempts exist before delivering either Probe.
	p.setDrop(func(_ types.NodeID, packet []byte) bool { return packet[1] == probe })
	if !p.a.Write(p.bID, []byte("a")) || !p.b.Write(p.aID, []byte("b")) {
		t.Fatal("initial write")
	}
	p.setDrop(nil)
	for i := 0; i < 12; i++ {
		p.tick(250 * time.Millisecond)
		time.Sleep(10 * time.Millisecond)
		if p.a.testEpoch(p.bID) != (EpochID{}) && p.a.testEpoch(p.bID) == p.b.testEpoch(p.aID) {
			break
		}
	}
	receivePayload(t, p.aRecv, "b")
	receivePayload(t, p.bRecv, "a")
	if p.a.testEpoch(p.bID) != p.b.testEpoch(p.aID) {
		t.Fatal("competing sessions diverged")
	}
}

// Several datagrams written before the session is up arrive in order; the
// waiting bytes and datagrams stay bounded.
func TestManagerPendingQueue(t *testing.T) {
	p := newManagerPair(t)
	p.setDrop(func(types.NodeID, []byte) bool { return true })
	p.a.SetMTU(100)
	if !p.a.Write(p.bID, bytes.Repeat([]byte{'x'}, 60)) || p.a.Write(p.bID, bytes.Repeat([]byte{'y'}, 41)) {
		t.Fatal("pending bytes not limited to one MTU")
	}
	for i := 1; i < pendingDatagrams; i++ {
		if !p.a.Write(p.bID, []byte{byte('a' + i)}) {
			t.Fatal("datagram within the limits refused", i)
		}
	}
	if p.a.Write(p.bID, []byte("z")) {
		t.Fatal("number of pending datagrams not limited")
	}
	p.setDrop(nil)
	p.tick(300 * time.Millisecond)
	receivePayload(t, p.bRecv, string(bytes.Repeat([]byte{'x'}, 60)))
	for i := 1; i < pendingDatagrams; i++ {
		receivePayload(t, p.bRecv, string(rune('a'+i)))
	}
	p.a.mu.Lock()
	defer p.a.mu.Unlock()
	if p.a.pending != 0 || p.a.peers[p.bID].pending != nil {
		t.Fatal("pending accounting after the flush")
	}
}
