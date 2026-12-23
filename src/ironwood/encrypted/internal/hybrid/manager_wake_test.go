package hybrid

import (
	"bytes"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
)

func (m *Manager) plannedWake() time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.next
}

// settle runs ticks until the peers' setup leftovers (Ack cache, limiter and
// spent entries) are gone and only the quiet session remains.
func (p *managerPair) settle(t *testing.T) {
	t.Helper()
	for range 25 {
		p.tick(time.Second)
	}
	for _, m := range []*Manager{p.a, p.b} {
		m.mu.Lock()
		quiet := m.limits.wait() == managerIdle && len(m.peers) == 1
		for _, peer := range m.peers {
			quiet = quiet && peer.attempt == nil && len(peer.acks) == 0 && peer.epochs.Current != nil
		}
		m.mu.Unlock()
		if !quiet {
			t.Fatal("session did not become quiet")
		}
	}
}

func establish(t *testing.T, p *managerPair) {
	t.Helper()
	if !p.a.Write(p.bID, []byte("up")) {
		t.Fatal("write denied")
	}
	receivePayload(t, p.bRecv, "up")
}

func TestManagerSleepsWithoutState(t *testing.T) {
	p := newManagerPair(t)
	if !p.a.plannedWake().IsZero() {
		t.Fatal("empty manager plans a wake-up")
	}
	establish(t, p)
	if p.a.plannedWake().IsZero() || p.b.plannedWake().IsZero() {
		t.Fatal("no wake-up planned with a session")
	}
	p.settle(t) // answers the write, so no silence recovery starts below
	p.tick(idleReceiveTimeout)
	// The first tick ends the session, the second finds nothing left.
	p.tick(20 * time.Second)
	if !p.a.plannedWake().IsZero() || !p.b.plannedWake().IsZero() {
		t.Fatal("wake-up planned after all state expired")
	}
	// The loop starts again from its sleep.
	establish(t, p)
}

// A setup started from a sleeping loop retransmits by the loop alone.
func TestManagerSleepingLoopRetransmits(t *testing.T) {
	var probes atomic.Int32
	remote := managerIdentity(t, 2)
	id, _ := remote.Suite().ID(remote.PublicBytes())
	m := NewManager(managerIdentity(t, 1), func(types.NodeID, bool, []byte) bool { return true },
		func(_ types.NodeID, packet []byte) {
			if packet[1] == probe {
				probes.Add(1)
			}
		}, func(types.NodeID, []byte) {})
	defer m.Close()
	time.Sleep(2 * managerTick)
	start := time.Now()
	if !m.Write(id, []byte("x")) {
		t.Fatal("write denied")
	}
	waitManager(t, func() bool { return probes.Load() >= 3 })
	if took := time.Since(start); took < initialRetransmit+2*initialRetransmit {
		t.Fatalf("three probes after %v", took)
	}
}

func TestManagerQuietSessionWakeups(t *testing.T) {
	var ticks atomic.Int32
	var counting, revoked atomic.Bool
	recv := make(chan []byte, 8)
	ka, kb := managerIdentity(t, 1), managerIdentity(t, 2)
	aID, _ := ka.Suite().ID(ka.PublicBytes())
	bID, _ := kb.Suite().ID(kb.PublicBytes())
	var a, b *Manager
	a = NewManager(ka, func(_ types.NodeID, outgoing bool, plain []byte) bool {
		// advance asks once per tick for a peer that is allowed.
		if counting.Load() && outgoing && plain == nil {
			ticks.Add(1)
		}
		return !revoked.Load()
	}, func(_ types.NodeID, packet []byte) { b.Receive(aID, packet) }, func(types.NodeID, []byte) {})
	defer a.Close()
	b = NewManager(kb, func(types.NodeID, bool, []byte) bool { return true },
		func(_ types.NodeID, packet []byte) { a.Receive(bID, packet) },
		func(_ types.NodeID, data []byte) { recv <- bytes.Clone(data) })
	defer b.Close()
	if !a.Write(bID, []byte("up")) {
		t.Fatal("write denied")
	}
	receivePayload(t, recv, "up")
	// Drop the limiter entries of the setup: their expiry takes 20 s.
	a.mu.Lock()
	for i := range a.limits.partitions {
		clear(a.limits.partitions[i].peers)
	}
	a.mu.Unlock()
	time.Sleep(4 * managerTick) // the last tick at the setup rate
	counting.Store(true)
	time.Sleep(2 * time.Second)
	counting.Store(false)
	if n := ticks.Load(); n < 1 || n > 4 {
		t.Fatalf("%d wake-ups in 2 s", n)
	}
	// A policy change erases the keys without any packet.
	revoked.Store(true)
	changed := time.Now()
	waitManager(t, func() bool { return a.testEpoch(bID) == (EpochID{}) })
	if took := time.Since(changed); took > managerSleep+500*time.Millisecond {
		t.Fatalf("keys erased %v after the policy change", took)
	}
}

// planned moves the clock from wake-up to wake-up, as the loop does, and
// returns when the condition first holds.
func (p *managerPair) planned(t *testing.T, m *Manager, limit time.Duration, done func() bool) time.Duration {
	t.Helper()
	start := p.clock.read()
	for !done() {
		next := m.plannedWake()
		if next.IsZero() || next.Sub(p.clock.read()) > managerSleep || next.Sub(start) > limit {
			t.Fatalf("planned wake-up %v after %v", next, p.clock.read().Sub(start))
		}
		p.clock.add(max(next.Sub(p.clock.read()), 0))
		m.mu.Lock()
		out := m.tick(m.now())
		m.mu.Unlock()
		m.output(out)
	}
	return p.clock.read().Sub(start)
}

func TestManagerQuietDeadlines(t *testing.T) {
	near := func(t *testing.T, what string, got, want time.Duration) {
		t.Helper()
		if got < want || got > want+managerTick {
			t.Fatalf("%s after %v, want %v", what, got, want)
		}
	}
	t.Run("keepalive", func(t *testing.T) {
		p := newManagerPair(t)
		establish(t, p)
		p.settle(t)
		p.clock.add(300 * time.Millisecond) // not on the grid of 1 s sleeps
		establish(t, p)
		var sent atomic.Bool
		p.setDrop(func(from types.NodeID, packet []byte) bool {
			if from == p.bID && len(packet) == DataOverhead {
				sent.Store(true)
			}
			return false
		})
		near(t, "keepalive", p.planned(t, p.b, time.Minute, sent.Load), replyTimeout)
	})
	t.Run("silence", func(t *testing.T) {
		p := newManagerPair(t)
		establish(t, p)
		p.settle(t)
		p.setDrop(func(types.NodeID, []byte) bool { return true })
		p.a.Write(p.bID, []byte("lost"))
		near(t, "silence", p.planned(t, p.a, time.Minute, func() bool {
			p.a.mu.Lock()
			defer p.a.mu.Unlock()
			a := p.a.peers[p.bID].attempt
			return a != nil && a.Header.Mode == setup
		}), silenceTimeout)
	})
	t.Run("idle", func(t *testing.T) {
		p := newManagerPair(t)
		establish(t, p)
		p.settle(t)
		establish(t, p)
		p.tick(replyTimeout) // b's keepalive ends a's silence timer
		send := p.planned(t, p.a, 5*time.Minute, func() bool {
			p.a.mu.Lock()
			defer p.a.mu.Unlock()
			return !p.a.peers[p.bID].epochs.Current.Lifetime.CanSend()
		})
		near(t, "send expiry", send+replyTimeout, idleSendTimeout)
		erase := p.planned(t, p.a, 5*time.Minute, func() bool { return p.a.testEpoch(p.bID) == (EpochID{}) })
		if got := replyTimeout + send + erase; got < idleReceiveTimeout || got > idleReceiveTimeout+2*managerTick {
			t.Fatalf("keys erased after %v", got)
		}
	})
}

func TestLifetimeRemaining(t *testing.T) {
	now := time.Unix(1000, 0)
	l := NewLifetime(now)
	check := func(what string, soft bool, want time.Duration) {
		t.Helper()
		if got := l.Remaining(now, soft); got != want {
			t.Fatalf("%s: %v, want %v", what, got, want)
		}
	}
	check("idle", false, idleSendTimeout)
	check("soft limit", true, 0)
	l.Received(now, true)
	check("reply", false, replyTimeout)
	l.Sent(now, true)
	check("silence", false, silenceTimeout)
	l.Received(now, false)
	l.lastActivity = now.Add(rekeyAge)
	check("rekey", false, rekeyAge)
	l.RekeyFailed(now.Add(rekeyAge))
	check("rekey pause", false, rekeyAge+rekeyRetryPause)
	l.RekeyFailed(now.Add(hardAge))
	check("hard age", false, hardAge)
	l.Tick(now.Add(hardAge), false, false, false)
	check("receive only", false, rekeyAge+idleReceiveTimeout)
}

func TestManagerCloseWhileSleeping(t *testing.T) {
	m := NewManager(managerIdentity(t, 1), func(types.NodeID, bool, []byte) bool { return true },
		func(types.NodeID, []byte) {}, func(types.NodeID, []byte) {})
	time.Sleep(2 * managerTick)
	done := make(chan struct{})
	go func() { m.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Close blocked on the sleeping loop")
	}
}
