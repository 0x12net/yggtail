package hybrid

import (
	"bytes"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
)

// Simulate restarting the receiver behind a relay without closing the
// sender's path or giving it an out-of-band restart notification.
func TestManagerOneWayReceiverRestart(t *testing.T) {
	p := newManagerPair(t)
	if !p.a.Write(p.bID, []byte("before")) {
		t.Fatal("initial write")
	}
	receivePayload(t, p.bRecv, "before")
	old := p.a.testEpoch(p.bID)
	p.tick(replyTimeout) // receive a keepalive from the old instance
	p.b.Close()

	receiver := NewManager(managerIdentity(t, 2), func(types.NodeID, bool, []byte) bool { return true },
		func(_ types.NodeID, packet []byte) { p.a.Receive(p.bID, packet) },
		func(_ types.NodeID, data []byte) { p.bRecv <- bytes.Clone(data) })
	receiver.mu.Lock()
	receiver.now = p.clock.read
	receiver.mu.Unlock()
	p.mu.Lock()
	p.b = receiver
	p.mu.Unlock()

	for i := 0; i < 15; i++ {
		if !p.a.Write(p.bID, []byte("after")) {
			t.Fatalf("write %d", i)
		}
		if current := p.a.testEpoch(p.bID); current != old {
			t.Fatalf("premature replacement at %d", i)
		}
		p.tick(time.Second)
	}
	// At t=15 the first unanswered send expires. The next write can be
	// queued for fresh setup or sent on the newly confirmed epoch.
	p.a.Write(p.bID, []byte("after"))
	receivePayload(t, p.bRecv, "after")
	waitManager(t, func() bool {
		next := p.a.testEpoch(p.bID)
		return next != (EpochID{}) && next != old && next == p.b.testEpoch(p.aID)
	})
}

func TestManagerPeriodicGossipAcrossIdlePeriods(t *testing.T) {
	p := newManagerPair(t)
	if !p.a.Write(p.bID, []byte("gossip")) {
		t.Fatal("initial gossip")
	}
	receivePayload(t, p.bRecv, "gossip")
	old := p.a.testEpoch(p.bID)
	// 70 seconds is the maximum ordinary gossip interval. The keepalive
	// does not refresh idle time; the next gossip must use the same epoch.
	for range 6 {
		p.tick(replyTimeout)
		p.tick(70*time.Second - replyTimeout)
		if !p.a.Write(p.bID, []byte("gossip")) {
			t.Fatal("gossip write")
		}
		receivePayload(t, p.bRecv, "gossip")
		if p.a.testEpoch(p.bID) != old || p.b.testEpoch(p.aID) != old {
			t.Fatal("gossip created a new setup")
		}
	}
}

func TestManagerAsymmetricIdleExpiry(t *testing.T) {
	p := newManagerPair(t)
	if !p.a.Write(p.bID, []byte("first")) {
		t.Fatal("initial write")
	}
	receivePayload(t, p.bRecv, "first")
	old := p.a.testEpoch(p.bID)
	// Deliver a subsequent packet one second later than it was sent.
	p.tick(time.Second)
	var delayed []byte
	p.setDrop(func(from types.NodeID, packet []byte) bool {
		if from == p.aID && packet[1] == dataType {
			delayed = bytes.Clone(packet)
			return true
		}
		return false
	})
	if !p.a.Write(p.bID, []byte("delayed")) {
		t.Fatal("delayed write")
	}
	p.setDrop(nil)
	if len(delayed) == 0 {
		t.Fatal("missing delayed wire packet")
	}
	p.tick(time.Second)
	p.b.Receive(p.aID, delayed)
	receivePayload(t, p.bRecv, "delayed")
	p.tick(replyTimeout)
	// A last sent at t=1, B last received at t=2. Keepalive is not
	// application activity, so A's sender expires one second first.
	p.tick(idleSendTimeout - replyTimeout - time.Second)
	p.a.mu.Lock()
	aSend := p.a.peers[p.bID].epochs.Current.Lifetime.CanSend()
	p.a.mu.Unlock()
	p.b.mu.Lock()
	bSend := p.b.peers[p.aID].epochs.Current.Lifetime.CanSend()
	p.b.mu.Unlock()
	if aSend || !bSend {
		t.Fatalf("asymmetric send expiry: A=%v B=%v", aSend, bSend)
	}
	p.tick(30 * time.Second)
	if p.a.testEpoch(p.bID) != (EpochID{}) || p.b.testEpoch(p.aID) != old {
		t.Fatal("asymmetric receive expiry")
	}
	p.tick(time.Second)
	if p.b.testEpoch(p.aID) != (EpochID{}) {
		t.Fatal("receiver retained expired keys")
	}
	if !p.a.Write(p.bID, []byte("fresh")) {
		t.Fatal("write after idle")
	}
	receivePayload(t, p.bRecv, "fresh")
	if next := p.a.testEpoch(p.bID); next == (EpochID{}) || next == old {
		t.Fatal("did not create fresh setup")
	}
}

func TestManagerHardLimitFallbackAfterRekeyFailure(t *testing.T) {
	for _, tc := range []struct {
		name  string
		limit func(*Epoch, time.Time)
	}{
		{"packets", func(e *Epoch, _ time.Time) { e.send.next = hardPackets }},
		{"bytes", func(e *Epoch, _ time.Time) { e.send.plaintextBytes = hardBytes }},
		{"age", func(e *Epoch, now time.Time) { e.Lifetime.installed = now.Add(-hardAge) }},
	} {
		t.Run(tc.name, func(t *testing.T) { testManagerHardLimitFallback(t, tc.limit) })
	}
}

func testManagerHardLimitFallback(t *testing.T, limit func(*Epoch, time.Time)) {
	p := newManagerPair(t)
	if !p.a.Write(p.bID, []byte("first")) {
		t.Fatal("initial write")
	}
	receivePayload(t, p.bRecv, "first")
	old := p.a.testEpoch(p.bID)
	p.setDrop(func(_ types.NodeID, packet []byte) bool { return packet[1] != dataType && packet[2] == rekey })
	p.a.mu.Lock()
	p.a.peers[p.bID].epochs.Current.send.next = softPackets
	p.a.mu.Unlock()
	p.tick(time.Millisecond)
	p.a.mu.Lock()
	first := p.a.peers[p.bID].attempt
	if first == nil || first.Header.Mode != rekey {
		p.a.mu.Unlock()
		t.Fatal("no initial rekey")
	}
	attemptID := first.Header.Attempt
	p.a.mu.Unlock()
	p.tick(attemptTimeout)
	p.a.mu.Lock()
	if p.a.peers[p.bID].attempt != nil {
		p.a.mu.Unlock()
		t.Fatal("retry before pause")
	}
	p.a.mu.Unlock()
	p.tick(rekeyRetryPause)
	p.a.mu.Lock()
	next := p.a.peers[p.bID].attempt
	if next == nil || next.Header.Attempt == attemptID || next.Header.Mode != rekey {
		p.a.mu.Unlock()
		t.Fatal("missing fresh rekey after retry pause")
	}
	limit(p.a.peers[p.bID].epochs.Current, p.clock.read())
	p.a.mu.Unlock()
	p.tick(time.Millisecond)
	// Hard limit must supersede the failing rekey and stop old sends. The
	// setup can complete even while mode-1 traffic is being dropped.
	p.a.Write(p.bID, []byte("fallback"))
	receivePayload(t, p.bRecv, "fallback")
	if next := p.a.testEpoch(p.bID); next == (EpochID{}) || next == old || next != p.b.testEpoch(p.aID) {
		t.Fatal("hard limit did not recover via setup")
	}
}

func TestManagerRekeyWithSetupCookieSaturation(t *testing.T) {
	p := newManagerPair(t)
	if !p.a.Write(p.bID, []byte("first")) {
		t.Fatal("initial write")
	}
	receivePayload(t, p.bRecv, "first")
	old := p.a.testEpoch(p.bID)
	// Exhaust the complete setup budget of the receiving manager while the
	// fake clock stands still. All probes claim the established member.
	h := NewHeader(p.aID, p.bID, EpochID{})
	for range 4200 {
		p.b.Receive(p.aID, h.Probe())
	}
	p.b.mu.Lock()
	exhausted := p.b.cookies.setupBudget.credit < int64(time.Second)
	p.b.mu.Unlock()
	if !exhausted {
		t.Fatal("setup Cookie budget was not saturated")
	}
	if !p.a.Write(p.bID, []byte("during flood")) {
		t.Fatal("data stopped")
	}
	receivePayload(t, p.bRecv, "during flood")
	p.a.mu.Lock()
	p.a.peers[p.bID].epochs.Current.send.next = softPackets
	p.a.mu.Unlock()
	p.tick(0)
	waitManager(t, func() bool {
		next := p.a.testEpoch(p.bID)
		return next != (EpochID{}) && next != old && next == p.b.testEpoch(p.aID)
	})
	if !p.a.Write(p.bID, []byte("after rekey")) {
		t.Fatal("post-rekey write")
	}
	receivePayload(t, p.bRecv, "after rekey")
}
