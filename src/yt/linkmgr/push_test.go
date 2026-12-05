package linkmgr

import (
	"context"
	"net/url"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/core"
)

type pushRecorder struct {
	mu            sync.Mutex
	keys, targets []string
}

func (p *pushRecorder) due(key string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return !slices.Contains(p.keys, key)
}
func (p *pushRecorder) push(_ context.Context, u *url.URL, key string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.keys = append(p.keys, key)
	p.targets = append(p.targets, u.String())
}
func (p *pushRecorder) list() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.targets)
}

// waitPushes waits until no push of mgr is in flight.
func waitPushes(t *testing.T, mgr *Manager) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		mgr.mu.Lock()
		n := len(mgr.pushing)
		mgr.mu.Unlock()
		if n == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("push did not finish")
		}
	}
}

// Without links, a pinned hint gets one push before its dial; an unpinned
// hint never gets one (section 6.7).
func TestPushBeforeBootstrapDial(t *testing.T) {
	m := &model{}
	key, _ := pub(1)
	unpinned, pinned := "quic://203.0.113.5:80", "quic://203.0.113.6:80?key="+key
	mgr := New(m, "", 1, time.Minute, nil)
	p := &pushRecorder{}
	mgr.UsePush(p.due, p.push)
	mgr.Update(nil, []string{unpinned, pinned}, nil)
	now := time.Unix(100, 0)
	mgr.step(now)
	if !slices.Equal(m.calls, []string{unpinned}) {
		t.Fatal("pinned hint dialed before its push:", m.calls)
	}
	waitPushes(t, mgr)
	if !slices.Equal(p.list(), []string{pinned}) {
		t.Fatal("pushes:", p.list())
	}
	mgr.step(now.Add(time.Millisecond))
	if !slices.Equal(m.calls, []string{unpinned, pinned}) || len(p.list()) != 1 {
		t.Fatal("pinned hint not dialed once after its push:", m.calls, p.list())
	}
}

// A push without a verdict leaves the key due: the round still dials, and
// the push is repeated only with the next round, after the dial backoff.
func TestFailedPushRetriedPerRound(t *testing.T) {
	m := &model{}
	key, _ := pub(1)
	pinned := "quic://203.0.113.6:80?key=" + key
	mgr := New(m, "", 1, time.Minute, nil)
	var pushes int
	mgr.UsePush(func(string) bool { return true }, func(context.Context, *url.URL, string) { pushes++ })
	mgr.Update(nil, []string{pinned}, nil)
	now := time.Unix(100, 0)
	mgr.step(now)
	waitPushes(t, mgr)
	for i := range 5 {
		mgr.step(now.Add(time.Duration(i+1) * 100 * time.Millisecond))
	}
	if pushes != 1 || len(m.calls) != 1 {
		t.Fatal("same round:", pushes, m.calls)
	}
	// The dial times out after 10 s; the next round pushes again once its backoff passed.
	mgr.step(now.Add(11 * time.Second))
	mgr.step(now.Add(13 * time.Second))
	waitPushes(t, mgr)
	if pushes != 2 {
		t.Fatal("next round:", pushes, m.calls)
	}
	mgr.step(now.Add(13*time.Second + time.Millisecond))
	if len(m.calls) != 2 {
		t.Fatal("not dialed after the repeated push:", m.calls)
	}
}

// Endpoint records of members get a push while the node has no links, and
// none once it has one.
func TestPushOnlyWithoutLinks(t *testing.T) {
	linked, linkedKey := pub(1)
	key, _ := pub(2)
	records := map[string][]string{linked: {"quic://203.0.113.5:80"}, key: {"quic://203.0.113.6:80"}}
	m := &model{peers: []core.PeerInfo{{URI: "quic://203.0.113.5:80", Up: true, Key: linkedKey}}}
	mgr := New(m, "", 2, time.Minute, nil)
	p := &pushRecorder{}
	mgr.UsePush(p.due, p.push)
	mgr.Update(records, nil, nil)
	mgr.step(time.Unix(100, 0))
	if !slices.Equal(m.calls, []string{"quic://203.0.113.6:80?key=" + key}) || len(p.list()) != 0 {
		t.Fatal("with a link:", m.calls, p.list())
	}

	m = &model{}
	mgr = New(m, "", 2, time.Minute, nil)
	mgr.UsePush(p.due, p.push)
	mgr.Update(records, nil, nil)
	mgr.step(time.Unix(100, 0))
	waitPushes(t, mgr)
	if len(m.calls) != 0 || len(p.list()) != 2 {
		t.Fatal("without links:", m.calls, p.list())
	}
	mgr.step(time.Unix(100, 1))
	if len(m.calls) != 2 {
		t.Fatal("not dialed after the push:", m.calls)
	}
}
