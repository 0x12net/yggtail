package hybrid

import (
	"bytes"
	"crypto/cipher"
	"encoding/binary"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
)

// hookedAEAD runs a function in the middle of each decryption.
type hookedAEAD struct {
	cipher.AEAD
	open func()
}

func (h hookedAEAD) Open(dst, nonce, ciphertext, aad []byte) ([]byte, error) {
	h.open()
	return h.AEAD.Open(dst, nonce, ciphertext, aad)
}

// capture returns the wire packet of one datagram from a to b without
// delivering it.
func (p *managerPair) capture(t *testing.T, payload string) []byte {
	t.Helper()
	var packet []byte
	p.setDrop(func(from types.NodeID, wire []byte) bool {
		if from == p.aID && wire[1] == dataType {
			packet = bytes.Clone(wire)
		}
		return true
	})
	defer p.setDrop(nil)
	if !p.a.Write(p.bID, []byte(payload)) || packet == nil {
		t.Fatal("no packet")
	}
	return packet
}

// duringOpen makes b run f once while it decrypts the next packet from a.
func (p *managerPair) duringOpen(f func()) {
	p.b.mu.Lock()
	defer p.b.mu.Unlock()
	d := p.b.peers[p.aID].epochs.Current.receive
	var ran atomic.Bool // not a sync.Once: f may receive packets itself
	d.aead = hookedAEAD{AEAD: d.aead, open: func() {
		if ran.CompareAndSwap(false, true) {
			f()
		}
	}}
}

func (m *Manager) rx(id types.NodeID) uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p := m.peers[id]; p != nil {
		return p.rx
	}
	return 0
}

func noPayload(t *testing.T, ch chan []byte) {
	t.Helper()
	select {
	case got := <-ch:
		t.Fatalf("delivered %q", got)
	default:
	}
}

// Every hook takes Manager.mu, so these tests hang if decryption holds it.
func TestManagerStateChangesDuringOpen(t *testing.T) {
	setupPair := func(t *testing.T) (*managerPair, []byte) {
		p := newManagerPair(t)
		establish(t, p)
		return p, p.capture(t, "late")
	}
	t.Run("epoch discarded", func(t *testing.T) {
		p, packet := setupPair(t)
		p.duringOpen(func() {
			p.b.mu.Lock()
			defer p.b.mu.Unlock()
			p.b.remove(p.aID, p.b.peers[p.aID])
			p.b.peer(p.aID) // a new, empty peer of the same ID
		})
		p.b.Receive(p.aID, packet)
		noPayload(t, p.bRecv)
		if p.b.rx(p.aID) != 0 {
			t.Fatal("new peer counts a packet of the old one")
		}
	})
	t.Run("epoch expired", func(t *testing.T) {
		p, packet := setupPair(t)
		p.duringOpen(func() { p.clock.add(idleReceiveTimeout) })
		before := p.b.rx(p.aID)
		p.b.Receive(p.aID, packet)
		noPayload(t, p.bRecv)
		if p.b.rx(p.aID) != before {
			t.Fatal("expired epoch counts a packet")
		}
	})
	t.Run("sending expired", func(t *testing.T) {
		p, packet := setupPair(t)
		var last time.Time
		p.duringOpen(func() {
			p.b.mu.Lock()
			last = p.b.peers[p.aID].epochs.Current.Lifetime.lastActivity
			p.b.mu.Unlock()
			p.clock.add(idleSendTimeout)
		})
		p.b.Receive(p.aID, packet)
		receivePayload(t, p.bRecv, "late")
		p.b.mu.Lock()
		defer p.b.mu.Unlock()
		if !p.b.peers[p.aID].epochs.Current.Lifetime.lastActivity.Equal(last) {
			t.Fatal("late packet extended the session")
		}
	})
	t.Run("manager closed", func(t *testing.T) {
		p, packet := setupPair(t)
		closed := make(chan struct{})
		p.duringOpen(func() {
			go func() { p.b.Close(); close(closed) }()
			for !p.b.closed.Load() {
				time.Sleep(time.Millisecond)
			}
			select {
			case <-closed:
				t.Error("Close did not wait for the decryption")
			case <-time.After(20 * time.Millisecond):
			}
		})
		p.b.Receive(p.aID, packet)
		<-closed
		noPayload(t, p.bRecv)
	})
	t.Run("epoch replaced", func(t *testing.T) {
		p, packet := setupPair(t)
		old := p.b.testEpoch(p.aID)
		var lifetime Lifetime
		p.duringOpen(func() {
			p.a.mu.Lock()
			p.a.peers[p.bID].epochs.Current.send.next = softPackets
			p.a.mu.Unlock()
			p.tick(time.Millisecond)
			waitManager(t, func() bool { e := p.b.testEpoch(p.aID); return e != old && e != EpochID{} })
			p.b.mu.Lock()
			lifetime = *p.b.peers[p.aID].epochs.Current.Lifetime
			p.b.mu.Unlock()
		})
		p.b.Receive(p.aID, packet)
		// The retained epoch still delivers for two seconds, as for any
		// reordered packet, but refreshes nothing.
		receivePayload(t, p.bRecv, "late")
		p.b.mu.Lock()
		same := *p.b.peers[p.aID].epochs.Current.Lifetime == lifetime
		p.b.mu.Unlock()
		if !same {
			t.Fatal("packet of the old epoch refreshed the new one")
		}
		p.b.Receive(p.aID, packet)
		noPayload(t, p.bRecv)
	})
}

func TestManagerRevokedDuringOpen(t *testing.T) {
	var revoked atomic.Bool
	ka, kb := managerIdentity(t, 1), managerIdentity(t, 2)
	aID, _ := ka.Suite().ID(ka.PublicBytes())
	bID, _ := kb.Suite().ID(kb.PublicBytes())
	p := &managerPair{clock: &testClock{now: time.Unix(1000, 0)}, aID: aID, bID: bID, bRecv: make(chan []byte, 8)}
	p.a = NewManager(ka, func(types.NodeID, bool, []byte) bool { return true }, func(_ types.NodeID, packet []byte) {
		p.mu.Lock()
		drop := p.drop != nil && p.drop(aID, packet)
		p.mu.Unlock()
		if !drop {
			p.b.Receive(aID, packet)
		}
	}, func(types.NodeID, []byte) {})
	defer p.a.Close()
	p.b = NewManager(kb, func(types.NodeID, bool, []byte) bool { return !revoked.Load() },
		func(_ types.NodeID, packet []byte) { p.a.Receive(bID, packet) },
		func(_ types.NodeID, data []byte) { p.bRecv <- bytes.Clone(data) })
	defer p.b.Close()
	establish(t, p)
	packet := p.capture(t, "revoked")
	p.b.mu.Lock()
	peer := p.b.peers[aID]
	rx, highest := peer.rx, peer.epochs.Current.receive.replay.highest
	d := peer.epochs.Current.receive
	p.b.mu.Unlock()
	p.duringOpen(func() { revoked.Store(true) })
	p.b.Receive(aID, packet)
	noPayload(t, p.bRecv)
	p.b.mu.Lock()
	defer p.b.mu.Unlock()
	if peer.rx != rx || d.aead != nil && d.replay.highest != highest {
		t.Fatal("revoked packet changed the session")
	}
}

// Two copies decrypted at the same time: the second one passes the first
// replay check and must fail the second.
func TestManagerConcurrentDuplicate(t *testing.T) {
	p := newManagerPair(t)
	establish(t, p)
	packet := p.capture(t, "once")
	p.duringOpen(func() { p.b.Receive(p.aID, packet) })
	p.b.Receive(p.aID, packet)
	receivePayload(t, p.bRecv, "once")
	noPayload(t, p.bRecv)

	for i := range 50 {
		packet := p.capture(t, "race")
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() { p.b.Receive(p.aID, packet) })
		}
		wg.Wait()
		receivePayload(t, p.bRecv, "race")
		select {
		case <-p.bRecv:
			t.Fatalf("round %d: delivered twice", i)
		default:
		}
	}
}

func TestManagerForgedPacketChangesNothing(t *testing.T) {
	p := newManagerPair(t)
	establish(t, p)
	packet := p.capture(t, "good")
	forged := bytes.Clone(packet)
	binary.BigEndian.PutUint64(forged[18:], hardPackets-1)
	state := func() (Lifetime, ReplayWindow, uint64) {
		p.b.mu.Lock()
		defer p.b.mu.Unlock()
		peer := p.b.peers[p.aID]
		return *peer.epochs.Current.Lifetime, peer.epochs.Current.receive.replay, peer.rx
	}
	life, window, rx := state()
	p.b.Receive(p.aID, forged)
	if l, w, n := state(); l != life || w != window || n != rx {
		t.Fatal("forged packet changed the session")
	}
	noPayload(t, p.bRecv)
	p.b.Receive(p.aID, packet)
	receivePayload(t, p.bRecv, "good")
}

// Parallel writes use every sequence number once and stop at the hard limits.
func TestManagerParallelWrites(t *testing.T) {
	payload := []byte("parallel write")
	const room = 300
	t.Run("packets", func(t *testing.T) {
		testParallelWrites(t, payload, room, func(d *TrafficDirection) { d.next = hardPackets - room })
	})
	t.Run("bytes", func(t *testing.T) {
		testParallelWrites(t, payload, room, func(d *TrafficDirection) {
			d.plaintextBytes = hardBytes - uint64(room*len(payload)) - 1
		})
	})
}

func testParallelWrites(t *testing.T, payload []byte, room int, limit func(*TrafficDirection)) {
	p := newManagerPair(t)
	establish(t, p)
	const writers, each = 8, 50
	sent := bytes.Clone(payload)
	var mu sync.Mutex
	seen := map[uint64]int{}
	p.a.mu.Lock()
	epochs := &p.a.peers[p.bID].epochs
	epoch := epochs.Current.ID
	limit(epochs.Current.send)
	first := epochs.Current.send.next
	p.a.mu.Unlock()
	p.setDrop(func(from types.NodeID, packet []byte) bool {
		if from == p.aID && packet[1] == dataType && EpochID(packet[2:18]) == epoch && len(packet) > DataOverhead {
			mu.Lock()
			seen[binary.BigEndian.Uint64(packet[18:])]++
			mu.Unlock()
		}
		return true // rekeys fail, so the epoch meets its limit
	})
	var wg sync.WaitGroup
	for range writers {
		wg.Go(func() {
			for range each {
				p.a.Write(p.bID, payload)
			}
		})
	}
	wg.Wait()
	if !bytes.Equal(payload, sent) {
		t.Fatal("Write changed the caller's buffer")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != room {
		t.Fatalf("%d packets, room for %d", len(seen), room)
	}
	for seq, n := range seen {
		if n != 1 || seq < first || seq >= first+uint64(room) {
			t.Fatalf("sequence %d used %d times", seq, n)
		}
	}
}
