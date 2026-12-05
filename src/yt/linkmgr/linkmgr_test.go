package linkmgr

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"github.com/yggdrasil-network/yggdrasil-go/src/core"
	"net/netip"
	"net/url"
	"testing"
	"time"
)

type model struct {
	peers          []core.PeerInfo
	sessions       []core.SessionInfo
	calls, removed []string
}

func (m *model) GetPeers() []core.PeerInfo       { return m.peers }
func (m *model) GetSessions() []core.SessionInfo { return m.sessions }
func (m *model) CallPeer(u *url.URL, _ string) error {
	m.calls = append(m.calls, u.String())
	v := *u
	v.RawQuery = ""
	m.peers = append(m.peers, core.PeerInfo{URI: v.String()})
	return nil
}
func (m *model) RemovePeer(u *url.URL, _ string) error {
	m.removed = append(m.removed, u.String())
	for i, p := range m.peers {
		if p.URI == u.String() {
			m.peers = append(m.peers[:i], m.peers[i+1:]...)
			break
		}
	}
	return nil
}
func pub(v byte) (string, ed25519.PublicKey) {
	b := make(ed25519.PublicKey, 32)
	b[0] = v
	return hex.EncodeToString(b), b
}

func TestTimedDialAndCancellation(t *testing.T) {
	m := &model{}
	key, b := pub(1)
	q, tls := "quic://203.0.113.5:80", "tls://203.0.113.5:80"
	mgr := New(m, "", 1, time.Minute, nil)
	mgr.Update(map[string][]string{key: {tls, q}}, nil, nil)
	now := time.Unix(100, 0)
	mgr.step(now)
	if len(m.calls) != 1 || m.calls[0] != q+"?key="+key {
		t.Fatal(m.calls)
	}
	mgr.step(now.Add(249 * time.Millisecond))
	if len(m.calls) != 1 {
		t.Fatal("early TLS", m.calls)
	}
	mgr.step(now.Add(250 * time.Millisecond))
	if len(m.calls) != 2 || m.calls[1] != tls+"?key="+key {
		t.Fatal(m.calls)
	}
	m.peers[1].Up = true
	m.peers[1].Key = b
	mgr.step(now.Add(2 * time.Second))
	if len(m.peers) != 1 || m.peers[0].URI != tls || len(m.removed) != 1 {
		t.Fatal(m.peers, m.removed)
	}
	cache := mgr.DialCache()
	if cache[tls].LastOK != 102 {
		t.Fatal(cache)
	}
	restart := New(&model{}, "", 1, time.Minute, cache)
	restart.Update(map[string][]string{key: {q, tls}}, nil, nil)
	if restart.candidates([]string{q, tls})[0].raw != tls {
		t.Fatal("cached successful transport lost")
	}
}
func TestBootstrapBackoff(t *testing.T) {
	m := &model{}
	mgr := New(m, "", 0, time.Minute, nil)
	raw := "tls://192.0.2.1:80"
	mgr.Update(nil, []string{raw}, nil)
	now := time.Unix(100, 0)
	mgr.step(now)
	if len(m.calls) != 1 || m.calls[0] != raw {
		t.Fatal(m.calls)
	}
	m.peers = nil
	mgr.step(now.Add(time.Millisecond))
	mgr.step(now.Add(999 * time.Millisecond))
	if len(m.calls) != 1 {
		t.Fatal("early retry")
	}
	mgr.step(now.Add(1001 * time.Millisecond))
	if len(m.calls) != 2 || mgr.DialCache()[raw].Fails != 1 {
		t.Fatal(m.calls, mgr.dial)
	}
	_, k := pub(2)
	m.peers = append(m.peers, core.PeerInfo{URI: "tls://else.test:2", Up: true, Inbound: true, Key: k})
	mgr.step(now.Add(2 * time.Second))
	if len(mgr.attempts) != 0 || len(m.removed) == 0 {
		t.Fatal("bootstrap attempt survived existing link")
	}
	mgr.Update(nil, nil, nil)
	if len(mgr.dial) != 0 {
		t.Fatal("forgotten endpoint stayed cached")
	}
}

// A pinned hint is dialed with its own key; core reports the link without the query.
func TestPinnedBootstrap(t *testing.T) {
	m := &model{}
	key, k := pub(3)
	mgr := New(m, "", 0, time.Minute, nil)
	bare := "tls://192.0.2.1:80"
	raw := bare + "?key=" + key
	mgr.Update(nil, []string{raw}, nil)
	now := time.Unix(100, 0)
	mgr.step(now)
	if len(m.calls) != 1 || m.calls[0] != raw || len(mgr.attempts) != 1 {
		t.Fatal(m.calls, mgr.attempts)
	}
	mgr.step(now.Add(time.Second))
	if len(mgr.attempts) != 1 || mgr.DialCache()[raw].Fails != 0 {
		t.Fatal("pending pinned dial was not matched to its link", mgr.attempts)
	}
	m.peers[0].Up, m.peers[0].Key = true, k
	mgr.step(now.Add(2 * time.Second))
	if len(mgr.attempts) != 0 || mgr.DialCache()[raw].LastOK != 102 || len(m.removed) != 0 {
		t.Fatal(mgr.attempts, mgr.dial, m.removed)
	}
}
func TestSessionDemandAndIdle(t *testing.T) {
	m := &model{}
	key, k := pub(2)
	mgr := New(m, "", 0, 20*time.Second, nil)
	a := "quic://192.168.1.2:80"
	b := "tls://10.0.0.2:80"
	mgr.Update(map[string][]string{key: {a, b}}, nil, []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")})
	now := time.Unix(10, 0)
	mgr.step(now)
	if len(m.calls) != 0 {
		t.Fatal(m.calls)
	}
	m.sessions = []core.SessionInfo{{Key: k, TXBytes: 5}}
	mgr.step(now.Add(10 * time.Second))
	if len(m.calls) == 0 || m.calls[0] != b+"?key="+key {
		t.Fatal("wrong LAN preference", m.calls)
	}
	m.peers[0].Up = true
	m.peers[0].Key = k
	mgr.step(now.Add(11 * time.Second))
	mgr.step(now.Add(29 * time.Second))
	if len(m.peers) != 1 {
		t.Fatal("early expiry")
	}
	mgr.step(now.Add(32 * time.Second))
	if len(m.peers) != 0 {
		t.Fatal("direct link outlived idle deadline")
	}
}
func TestConcurrentLimitAndRevocation(t *testing.T) {
	c := &model{}
	m := New(c, "", 20, time.Minute, nil)
	records := map[string][]string{}
	for i := 1; i <= 14; i++ {
		k, _ := pub(byte(i))
		records[k] = []string{fmt.Sprintf("quic://203.0.113.%d:80", i)}
	}
	m.Update(records, nil, nil)
	m.step(time.Now())
	if len(c.calls) != 8 {
		t.Fatal(len(c.calls))
	}
	m.Update(nil, nil, nil)
	if len(c.removed) != 8 {
		t.Fatal("outstanding unauthorised dials", c.removed)
	}
}
func TestRotationAndDuplicate(t *testing.T) {
	self, _ := pub(7)
	a, ak := pub(1)
	b, bk := pub(2)
	c := &model{}
	m := New(c, self, 1, time.Minute, nil)
	x := "tls://203.0.113.1:80"
	y := "tls://203.0.113.2:80"
	c.peers = []core.PeerInfo{{Up: true, Key: ak, URI: x, Latency: 100 * time.Millisecond}}
	m.Update(map[string][]string{a: {x}, b: {y}}, nil, nil)
	now := time.Unix(100, 0)
	m.step(now)
	if !m.persistent[a] {
		t.Fatal(m.persistent)
	}
	m.latency[b] = 65 * time.Millisecond
	m.step(now.Add(10 * time.Minute))
	if !m.persistent[b] || len(c.calls) != 1 {
		t.Fatal("latency replacement", m.persistent, c.calls)
	}
	c.peers = []core.PeerInfo{{Up: true, Key: bk, URI: y, Inbound: false}, {Up: true, Key: bk, URI: "tls://203.0.113.2:50000", Inbound: true}}
	m.step(now.Add(11 * time.Minute))
	if len(c.peers) != 1 || !c.peers[0].Inbound {
		t.Fatal(c.peers)
	}
}

func TestManifestUpdateDuringHandshake(t *testing.T) {
	m := &model{}
	key, b := pub(2)
	mgr := New(m, "", 1, time.Minute, nil)
	q := "quic://203.0.113.5:80"
	tls := "tls://203.0.113.5:80"
	mgr.Update(map[string][]string{key: {q, tls}}, nil, nil)
	now := time.Now()
	mgr.step(now)
	mgr.step(now.Add(250 * time.Millisecond))
	// QUIC has just authenticated while TLS is still negotiating.
	m.peers[0].Up = true
	m.peers[0].Key = b
	mgr.Update(nil, nil, nil)
	if len(mgr.attempts) != 0 || len(m.peers) != 1 || m.peers[0].URI != q || len(m.removed) != 1 || m.removed[0] != tls {
		t.Fatal(m.peers, m.removed, mgr.attempts)
	}
}

func TestControlTrafficCannotKeepPrivateLinkAlive(t *testing.T) {
	key, k := pub(15)
	c := &model{}
	m := New(c, "", 1, 20*time.Second, nil)
	traffic := &Traffic{}
	m.UseTraffic(traffic)
	raw := "tls://192.168.1.10:80"
	m.Update(map[string][]string{key: {raw}}, nil, nil)
	now := time.Now()
	c.sessions = []core.SessionInfo{{Key: k, RXBytes: 500}}
	m.step(now)
	if len(c.calls) > 0 {
		t.Fatal("gossip triggered a direct link")
	}
	traffic.Mark(k)
	m.step(now.Add(10 * time.Second))
	if len(c.calls) != 1 {
		t.Fatal("IPv6 traffic should trigger a direct link")
	}
	c.peers[0].Up = true
	c.peers[0].Key = k
	m.step(now.Add(11 * time.Second))
	for i := 2; i < 5; i++ {
		c.sessions[0].RXBytes += 500
		m.step(now.Add(time.Duration(i) * 10 * time.Second))
	}
	if len(c.peers) != 0 {
		t.Fatal("gossip prevented direct link expiry")
	}
}
