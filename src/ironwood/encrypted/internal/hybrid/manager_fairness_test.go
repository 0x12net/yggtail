package hybrid

import (
	"bytes"
	"sync"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
)

// managerHub connects managers by ID. Packets to IDs without a manager are
// lost, which models unreachable destinations.
type managerHub struct {
	mu       sync.Mutex
	clock    *testClock
	managers map[types.NodeID]*Manager
	recv     map[types.NodeID]chan []byte
}

func newManagerHub(t *testing.T, seeds ...byte) (*managerHub, []types.NodeID) {
	t.Helper()
	h := &managerHub{clock: &testClock{now: time.Unix(1000, 0)}, managers: make(map[types.NodeID]*Manager), recv: make(map[types.NodeID]chan []byte)}
	policy := func(types.NodeID, bool, []byte) bool { return true }
	var ids []types.NodeID
	for _, seed := range seeds {
		key := managerIdentity(t, seed)
		id, _ := key.Suite().ID(key.PublicBytes())
		recv := make(chan []byte, 64)
		m := NewManager(key, policy, func(to types.NodeID, packet []byte) {
			h.mu.Lock()
			target := h.managers[to]
			h.mu.Unlock()
			if target != nil {
				target.Receive(id, packet)
			}
		}, func(_ types.NodeID, data []byte) { recv <- bytes.Clone(data) })
		m.mu.Lock()
		m.now = h.clock.read
		m.mu.Unlock()
		h.mu.Lock()
		h.managers[id], h.recv[id] = m, recv
		h.mu.Unlock()
		ids = append(ids, id)
		t.Cleanup(m.Close)
	}
	return h, ids
}

func (h *managerHub) tick(m *Manager, d time.Duration) {
	h.clock.add(d)
	m.mu.Lock()
	out := m.advanceAll(m.now())
	m.dispatch()
	m.mu.Unlock()
	m.output(out)
}

func deadIDs(t *testing.T, n int) []types.NodeID {
	t.Helper()
	ids := make([]types.NodeID, n)
	for i := range ids {
		key := managerIdentity(t, byte(100+i))
		ids[i], _ = key.Suite().ID(key.PublicBytes())
	}
	return ids
}

// writeAll models a monitoring host that keeps pinging offline members.
func writeAll(m *Manager, ids []types.NodeID) {
	for _, id := range ids {
		m.Write(id, []byte("ping"))
	}
}

// establishWithin keeps the dead demand running while fake time advances in
// manager ticks and reports how long the live session took.
func establishWithin(t *testing.T, h *managerHub, m *Manager, live types.NodeID, dead []types.NodeID, limit time.Duration) time.Duration {
	t.Helper()
	if !m.Write(live, []byte("hello")) {
		t.Fatal("live write refused")
	}
	for elapsed := time.Duration(0); elapsed <= limit; elapsed += managerTick {
		deadline := time.Now().Add(100 * time.Millisecond)
		for time.Now().Before(deadline) {
			if m.testEpoch(live) != (EpochID{}) {
				return elapsed
			}
			time.Sleep(time.Millisecond)
		}
		if elapsed%(500*time.Millisecond) == 0 {
			writeAll(m, dead)
		}
		m.Write(live, []byte("hello"))
		h.tick(m, managerTick)
	}
	t.Fatalf("live peer did not set up within %v", limit)
	return 0
}

// Regression for R-12: 40 unreachable destinations with continuous local
// demand must not keep a live peer from setting up.
func TestManagerDeadDestinationsDoNotStarveLive(t *testing.T) {
	h, ids := newManagerHub(t, 1, 2, 3)
	a, b, c := h.managers[ids[0]], ids[1], ids[2]
	dead := deadIDs(t, 40)

	// Burst: all dead destinations get demand at the same moment as the live one.
	writeAll(a, dead)
	establishWithin(t, h, a, b, dead, time.Second)
	receivePayload(t, h.recv[b], "hello")

	// Steady state: dead destinations have failed and are backing off.
	for elapsed := time.Duration(0); elapsed < 20*time.Second; elapsed += managerTick {
		if elapsed%(500*time.Millisecond) == 0 {
			writeAll(a, dead)
		}
		h.tick(a, managerTick)
	}
	a.mu.Lock()
	backingOff, held := 0, 0
	for _, id := range dead {
		if p := a.peers[id]; p != nil && p.setupFailures > 0 {
			backingOff++
		}
		// Only the dead ones: the live peer may hold a slot of its own.
		if a.limits.HoldsCandidate(id) {
			held++
		}
	}
	a.mu.Unlock()
	if backingOff != len(dead) {
		t.Fatalf("only %d of %d dead destinations back off", backingOff, len(dead))
	}
	if held != 0 {
		t.Fatalf("dead destinations hold %d candidate slots", held)
	}
	establishWithin(t, h, a, c, dead, time.Second)
	receivePayload(t, h.recv[c], "hello")
}

func TestSetupBackoffSchedule(t *testing.T) {
	want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 16 * time.Second, 16 * time.Second}
	for i, d := range want {
		if got := setupBackoff(i + 1); got != d {
			t.Fatalf("failure %d: backoff %v, expected %v", i+1, got, d)
		}
	}
	if got := setupBackoff(1 << 20); got != setupBackoffCap {
		t.Fatalf("large failure count: %v", got)
	}
}

func TestManagerSetupBackoffResetsOnSuccess(t *testing.T) {
	p := newManagerPair(t)
	p.setDrop(func(from types.NodeID, _ []byte) bool { return from == p.aID })
	state := func() (failures int, retry time.Time, attempt bool) {
		p.a.mu.Lock()
		defer p.a.mu.Unlock()
		q := p.a.peers[p.bID]
		if q == nil {
			return 0, time.Time{}, false
		}
		return q.setupFailures, q.setupRetry, q.attempt != nil
	}
	p.a.Write(p.bID, []byte("lost"))
	if _, _, attempt := state(); !attempt {
		t.Fatal("no setup attempt")
	}
	p.tick(attemptTimeout)
	failures, retry, attempt := state()
	if failures != 1 || attempt || !retry.Equal(p.clock.read().Add(time.Second)) {
		t.Fatalf("after first failure: failures %d, attempt %v, retry %v", failures, attempt, retry)
	}
	// Demand during backoff does not start an attempt.
	p.a.Write(p.bID, []byte("lost"))
	if _, _, attempt := state(); attempt {
		t.Fatal("attempt during backoff")
	}
	p.tick(time.Second)
	p.a.Write(p.bID, []byte("lost"))
	if _, _, attempt := state(); !attempt {
		t.Fatal("no attempt after backoff")
	}
	p.tick(attemptTimeout)
	if failures, retry, _ := state(); failures != 2 || !retry.Equal(p.clock.read().Add(2*time.Second)) {
		t.Fatalf("after second failure: failures %d, retry %v", failures, retry)
	}

	p.setDrop(nil)
	p.tick(2 * time.Second)
	if !p.a.Write(p.bID, []byte("through")) {
		t.Fatal("write refused")
	}
	receiveSkipping(t, p.bRecv, "through", "lost")
	if failures, retry, _ := state(); failures != 0 || !retry.IsZero() {
		t.Fatalf("backoff kept after success: failures %d, retry %v", failures, retry)
	}
}

// A peer coming back may initiate itself; inbound setup ignores local backoff
// and its success clears it.
func TestManagerInboundSetupClearsBackoff(t *testing.T) {
	p := newManagerPair(t)
	p.setDrop(func(from types.NodeID, _ []byte) bool { return from == p.aID })
	p.a.Write(p.bID, []byte("lost"))
	p.tick(attemptTimeout)
	p.setDrop(nil)
	if !p.b.Write(p.aID, []byte("back")) {
		t.Fatal("inbound write refused")
	}
	receivePayload(t, p.aRecv, "back")
	p.a.mu.Lock()
	q := p.a.peers[p.bID]
	failures, retry := q.setupFailures, q.setupRetry
	p.a.mu.Unlock()
	if failures != 0 || !retry.IsZero() {
		t.Fatalf("inbound success kept backoff: failures %d, retry %v", failures, retry)
	}
}

// receiveSkipping waits for want and drops earlier datagrams equal to skip.
func receiveSkipping(t *testing.T, ch chan []byte, want, skip string) {
	t.Helper()
	for {
		select {
		case got := <-ch:
			if string(got) == want {
				return
			}
			if string(got) != skip {
				t.Fatalf("payload %q, expected %q", got, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("missing payload %q", want)
		}
	}
}
