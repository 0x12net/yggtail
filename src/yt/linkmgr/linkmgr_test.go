package linkmgr

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/core"
)

// model stands in for core: like core it holds one outgoing link per
// transport URI and refuses a second dial of it with ErrLinkAlreadyConfigured.
type model struct {
	peers          []core.PeerInfo
	sessions       []core.SessionInfo
	calls, removed []string
	refuse         map[string]error       // Call error by transport URI
	pins           map[string]string      // ?key= of the call that holds a transport URI
	ids            map[string]core.CallID // id of the call that holds a transport URI
	last           core.CallID
	dead           bool // dials are accepted but fail at once
}

func (m *model) GetPeers() []core.PeerInfo       { return m.peers }
func (m *model) GetSessions() []core.SessionInfo { return m.sessions }
func (m *model) Call(u *url.URL, _ string) (core.CallID, error) {
	v := *u
	v.RawQuery = ""
	if err := m.refuse[v.String()]; err != nil {
		return 0, err
	}
	for _, p := range m.peers {
		if !p.Inbound && p.URI == v.String() {
			return 0, core.ErrLinkAlreadyConfigured
		}
	}
	m.calls = append(m.calls, u.String())
	if m.pins == nil {
		m.pins, m.ids = map[string]string{}, map[string]core.CallID{}
	}
	m.last++
	if !m.dead {
		m.pins[v.String()] = u.Query().Get("key")
		m.ids[v.String()] = m.last
		m.peers = append(m.peers, core.PeerInfo{URI: v.String()})
	}
	return m.last, nil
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

// RemoveCall is RemovePeer for the call with that id only, as in core: a
// link the test put in peers by hand carries no id and is never removed.
func (m *model) RemoveCall(u *url.URL, _ string, id core.CallID) error {
	v := *u
	v.RawQuery = ""
	if held, ok := m.ids[v.String()]; id == 0 || !ok || held != id || !linked(m.peers, v.String()) {
		return core.ErrLinkNotConfigured
	}
	return m.drop(&v)
}

// RemovePinnedCall is RemovePeer for the call with u's pin only, as in core.
func (m *model) RemovePinnedCall(u *url.URL, _ string) error {
	v := *u
	v.RawQuery = ""
	if pin, ok := m.pins[v.String()]; ok && linked(m.peers, v.String()) && pin != u.Query().Get("key") {
		return core.ErrLinkNotConfigured
	}
	return m.drop(&v)
}
func (m *model) drop(v *url.URL) error {
	delete(m.pins, v.String())
	delete(m.ids, v.String())
	return m.RemovePeer(v, "")
}
func pub(v byte) (string, ed25519.PublicKey) {
	b := make(ed25519.PublicKey, 32)
	b[0] = v
	return hex.EncodeToString(b), b
}

// anchor is an inbound link from another member over a public address: with
// it, an idle link is not the node's last one and may be closed.
func anchor() core.PeerInfo {
	_, k := pub(99)
	return core.PeerInfo{URI: "tls://198.51.100.99:5000", RemoteAddr: "198.51.100.99:5000", Up: true, Inbound: true, Key: k}
}

func linked(peers []core.PeerInfo, uri string) bool {
	return slices.ContainsFunc(peers, func(p core.PeerInfo) bool { return p.URI == uri && !p.Inbound })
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
	if cache[key+" "+tls].LastOK != 102 {
		t.Fatal(cache)
	}
	restart := New(&model{}, "", 1, time.Minute, cache)
	restart.Update(map[string][]string{key: {q, tls}}, nil, nil)
	if restart.candidates(key, []string{q, tls})[0].raw != tls {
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
	// One second of backoff plus at most a quarter of jitter.
	mgr.step(now.Add(1251 * time.Millisecond))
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
	m.peers = append(m.peers, anchor())
	mgr.step(now.Add(11 * time.Second))
	mgr.step(now.Add(29 * time.Second))
	if !linked(m.peers, b) {
		t.Fatal("early expiry")
	}
	mgr.step(now.Add(32 * time.Second))
	if linked(m.peers, b) {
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
	m.Update(map[string][]string{key: {raw}}, nil, []netip.Prefix{netip.MustParsePrefix("192.168.1.2/24")})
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
	c.peers = append(c.peers, anchor())
	m.step(now.Add(11 * time.Second))
	for i := 2; i < 5; i++ {
		c.sessions[0].RXBytes += 500
		m.step(now.Add(time.Duration(i) * 10 * time.Second))
	}
	if linked(c.peers, raw) {
		t.Fatal("gossip prevented direct link expiry")
	}
}

// A member listing another member's endpoint cannot push that endpoint into
// backoff (S-02): its dials of the endpoint, refused by core while the other
// member is linked there, are no failures, and the dial state is per member.
func TestForeignEndpointKeepsOwnerBackoff(t *testing.T) {
	h, hk := pub(1)
	mal, _ := pub(2)
	x := "quic://203.0.113.1:80"
	c := &model{peers: []core.PeerInfo{{URI: x, Up: true, Key: hk}}}
	mgr := New(c, "", 2, time.Minute, nil)
	mgr.Update(map[string][]string{h: {x}, mal: {x}}, nil, nil)
	now := time.Unix(100, 0)
	for i := range 600 {
		mgr.step(now.Add(time.Duration(i) * time.Second))
	}
	if len(c.calls) != 0 {
		t.Fatal("dialed a configured transport URI", c.calls)
	}
	if s := mgr.dial[endpointID{h, x}]; s.Fails != 0 || mgr.retry[endpointID{h, x}] != (time.Time{}) {
		t.Fatal("owner's endpoint backed off", s, mgr.retry)
	}
	if s := mgr.dial[endpointID{mal, x}]; s.Fails != 0 {
		t.Fatal("refused dial counted as a failure", s)
	}
	// The owner's link drops: it is redialed at once, pinned to its own key,
	// or right after the other member's dial of the same URI fails the pin.
	c.peers = nil
	mgr.step(now.Add(600 * time.Second))
	if len(c.calls) == 1 && c.calls[0] == x+"?key="+mal {
		c.peers = nil
		mgr.step(now.Add(601 * time.Second))
	}
	if !slices.Contains(c.calls, x+"?key="+h) {
		t.Fatal("owner not redialed", c.calls)
	}
}

// A failed dial of an endpoint backs off only that member's use of it.
func TestBackoffPerMemberAndEndpoint(t *testing.T) {
	a, _ := pub(1)
	b, _ := pub(2)
	x := "quic://203.0.113.1:80"
	c := &model{refuse: map[string]error{x: errors.New("unreachable")}}
	mgr := New(c, "", 2, time.Minute, nil)
	mgr.Update(map[string][]string{a: {x}}, nil, nil)
	now := time.Unix(100, 0)
	mgr.step(now)
	if mgr.dial[endpointID{a, x}].Fails != 1 {
		t.Fatal(mgr.dial)
	}
	delete(c.refuse, x)
	mgr.Update(map[string][]string{a: {x}, b: {x}}, nil, nil)
	mgr.step(now.Add(time.Millisecond))
	if !slices.Equal(c.calls, []string{x + "?key=" + b}) {
		t.Fatal("other member's dial held back", c.calls)
	}
}

// peers.cache keys dial state by member key and URI; hint state by the hint.
func TestDialCacheKeys(t *testing.T) {
	a, _ := pub(1)
	x, hint := "quic://203.0.113.1:80", "tls://192.0.2.1:80"
	cache := map[string]DialState{
		a + " " + x:       {LastOK: 5},
		hint:              {Fails: 2},
		"zz " + x:         {LastOK: 6},
		a + " notauri":    {LastOK: 7},
		a + " " + x + " ": {LastOK: 8},
	}
	mgr := New(&model{}, "", 1, time.Minute, cache)
	if len(mgr.dial) != 2 || mgr.dial[endpointID{a, x}].LastOK != 5 || mgr.dial[endpointID{"", hint}].Fails != 2 {
		t.Fatal(mgr.dial)
	}
	mgr.Update(map[string][]string{a: {x}}, []string{hint}, nil)
	out := mgr.DialCache()
	if len(out) != 2 || out[a+" "+x].LastOK != 5 || out[hint].Fails != 2 {
		t.Fatal(out)
	}
}

// churn returns a full record of fresh public endpoints for round i.
func churn(i int) []string {
	var list []string
	for j := range 16 {
		list = append(list, fmt.Sprintf("quic://203.0.113.%d:%d", 1+j, 1000+i))
	}
	return list
}

// A member reissuing its record with new addresses every second does not get
// a fresh budget each time (S-01): a used list ends its backoff, but its dials
// stay within the per-member budget, a burst of one full record then one per
// 15 s (measured: 19 dials in 60 s, 55 in 10 min).
func TestRecordChurnBudget(t *testing.T) {
	key, _ := pub(1)
	c := &model{dead: true}
	mgr := New(c, "", 1, time.Minute, nil)
	now := time.Unix(100, 0)
	for i := range 600 {
		at := now.Add(time.Duration(i) * 100 * time.Millisecond)
		if i%10 == 0 {
			mgr.Update(map[string][]string{key: churn(i)}, nil, nil)
		}
		mgr.step(at)
	}
	if budget := memberBurst + 60/15; len(c.calls) > budget || len(c.calls) < memberBurst {
		t.Fatalf("%d dials in 60 s, budget %d", len(c.calls), budget)
	}
	for i := 600; i < 6000; i++ {
		at := now.Add(time.Duration(i) * 100 * time.Millisecond)
		if i%10 == 0 {
			mgr.Update(map[string][]string{key: churn(i)}, nil, nil)
		}
		mgr.step(at)
	}
	if budget := memberBurst + 600/15; len(c.calls) > budget {
		t.Fatalf("%d dials in 10 min, budget %d", len(c.calls), budget)
	}
}

// A member in a long backoff that publishes a new address is dialed within
// one RecordInterval, not after its backoff; its failure count stays, so a
// failed dial of the new address backs it off one step further.
func TestNewAddressEndsMemberBackoff(t *testing.T) {
	key, _ := pub(1)
	c := &model{dead: true}
	mgr := New(c, "", 1, time.Minute, nil)
	mgr.Update(map[string][]string{key: churn(0)[:1]}, nil, nil)
	now := time.Unix(100, 0)
	// Step until the member has just failed into a backoff of minutes.
	at := now
	ms := mgr.member(key)
	for ; ms.fails < 9 || ms.next.Sub(at) < 4*time.Minute; at = at.Add(100 * time.Millisecond) {
		if at.Sub(now) > time.Hour {
			t.Fatal("member not in a long backoff", ms)
		}
		mgr.step(at)
	}
	fails, calls := ms.fails, len(c.calls)
	mgr.Update(map[string][]string{key: churn(1)[:1]}, nil, nil)
	deadline := at.Add(RecordInterval)
	for ; !at.After(deadline) && len(c.calls) == calls; at = at.Add(100 * time.Millisecond) {
		mgr.step(at)
	}
	if len(c.calls) != calls+1 || c.calls[calls] != churn(1)[0]+"?key="+key {
		t.Fatal("new address not dialed within RecordInterval", c.calls[calls:])
	}
	if !mgr.persistent[key] {
		t.Fatal("member with a new address is no persistent candidate", mgr.persistent)
	}
	mgr.step(at.Add(time.Millisecond))
	if ms.fails != min(fails+1, 10) {
		t.Fatal("failure count reset", fails, ms.fails)
	}
}

// The node's last up non-link-local link is never closed as idle: the node
// would dial its bootstrap hints at once and flap once per idle period. Once
// another link comes up, the idle link is closed.
func TestIdleKeepsLastLink(t *testing.T) {
	key, k := pub(1)
	punched := "quic://198.51.100.7:40000"
	hint := "tls://192.0.2.1:80"
	for _, tc := range []struct {
		name, uri string
		hints     []string
	}{
		{"punched", punched, nil},
		{"bootstrap", hint, []string{hint}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &model{sessions: []core.SessionInfo{{Key: k, TXBytes: 1}}}
			mgr := New(c, "", 1, time.Minute, nil)
			// No public endpoint: the member is never a persistent candidate.
			mgr.Update(map[string][]string{key: {}}, tc.hints, nil)
			now := time.Unix(100, 0)
			c.peers = []core.PeerInfo{{URI: tc.uri, RemoteAddr: "192.0.2.1:80", Up: true, Key: k}}
			mgr.step(now)
			if mgr.direct[key] != tc.uri {
				t.Fatal("link not adopted", mgr.direct)
			}
			for i := 1; i < 600; i++ {
				mgr.step(now.Add(time.Duration(i) * time.Second))
			}
			if len(c.removed) != 0 || len(c.calls) != 0 || !linked(c.peers, tc.uri) {
				t.Fatal("last link closed or bootstrap redialed", c.removed, c.calls)
			}
			c.peers = append(c.peers, anchor())
			mgr.step(now.Add(600 * time.Second))
			if linked(c.peers, tc.uri) || len(c.calls) != 0 {
				t.Fatal("idle link kept beside another link", c.peers, c.calls)
			}
			if _, ok := mgr.direct[key]; ok {
				t.Fatal("closed link still owned", mgr.direct)
			}
		})
	}
}

// Every outgoing link to an idle member is closed, not only the one the
// manager adopted first.
func TestIdleClosesEveryOutgoingLink(t *testing.T) {
	key, k := pub(1)
	dialed, punched := "quic://203.0.113.1:80", "quic://198.51.100.7:40000"
	c := &model{sessions: []core.SessionInfo{{Key: k, TXBytes: 1}}}
	mgr := New(c, "", 0, time.Minute, nil)
	mgr.Update(map[string][]string{key: {}}, nil, nil)
	now := time.Unix(100, 0)
	c.peers = []core.PeerInfo{
		{URI: dialed, RemoteAddr: "203.0.113.1:80", Up: true, Key: k, Uptime: time.Second},
		{URI: punched, RemoteAddr: "198.51.100.7:40000", Up: true, Key: k},
		anchor(),
	}
	mgr.step(now)
	mgr.step(now.Add(61 * time.Second))
	if linked(c.peers, dialed) || linked(c.peers, punched) {
		t.Fatal("an outgoing link outlived the idle timeout", c.peers, c.removed)
	}
	// Without the anchor, the oldest link stays as the node's last one.
	c.peers = []core.PeerInfo{
		{URI: dialed, RemoteAddr: "203.0.113.1:80", Up: true, Key: k, Uptime: time.Second},
		{URI: punched, RemoteAddr: "198.51.100.7:40000", Up: true, Key: k},
	}
	c.sessions[0].TXBytes++
	mgr.step(now.Add(71 * time.Second))
	mgr.step(now.Add(132 * time.Second))
	if !linked(c.peers, dialed) || linked(c.peers, punched) {
		t.Fatal("wrong link kept as the last one", c.peers)
	}
}

// A member's changed list is used at most once per RecordInterval; the
// newest list waits, a removed member is forgotten at once.
func TestRecordInterval(t *testing.T) {
	key, _ := pub(1)
	x, y, z := "quic://203.0.113.1:80", "quic://203.0.113.2:80", "quic://203.0.113.3:80"
	mgr := New(&model{}, "", 0, time.Minute, nil)
	now := time.Unix(100, 0)
	mgr.Update(map[string][]string{key: {x}}, nil, nil)
	mgr.step(now)
	mgr.Update(map[string][]string{key: {y}}, nil, nil)
	mgr.step(now.Add(time.Second))
	mgr.Update(map[string][]string{key: {z}}, nil, nil)
	mgr.step(now.Add(RecordInterval - time.Millisecond))
	if !slices.Equal(mgr.records[key], []string{x}) {
		t.Fatal("list changed within the interval", mgr.records[key])
	}
	mgr.step(now.Add(RecordInterval))
	if !slices.Equal(mgr.records[key], []string{z}) {
		t.Fatal("newest list not used after the interval", mgr.records[key])
	}
	mgr.Update(nil, nil, nil)
	if _, ok := mgr.records[key]; ok || len(mgr.members) != 0 {
		t.Fatal("removed member kept", mgr.records, mgr.members)
	}
}

// An outgoing link the manager did not dial, as hole punching makes to an
// observed address, idles out like any on-demand link (R-09).
func TestPunchedLinkIdlesOut(t *testing.T) {
	key, k := pub(1)
	punched := "quic://198.51.100.7:40000"
	c := &model{sessions: []core.SessionInfo{{Key: k, TXBytes: 1}}}
	mgr := New(c, "", 0, time.Minute, nil)
	mgr.Update(map[string][]string{key: {}}, nil, nil)
	now := time.Unix(100, 0)
	mgr.step(now)
	c.peers = []core.PeerInfo{{URI: punched, RemoteAddr: "198.51.100.7:40000", Up: true, Key: k}, anchor()}
	mgr.step(now.Add(time.Second))
	if mgr.direct[key] != punched {
		t.Fatal("punched link not adopted", mgr.direct)
	}
	mgr.step(now.Add(59 * time.Second))
	if !linked(c.peers, punched) {
		t.Fatal("early expiry")
	}
	mgr.step(now.Add(61 * time.Second))
	if linked(c.peers, punched) || !slices.Equal(c.removed, []string{punched}) {
		t.Fatal("punched link outlived the idle timeout", c.peers, c.removed)
	}
}

// A persistent target that loses its slot hands its link to the on-demand
// links: without traffic it is closed. A link-local link from multicast
// discovery is never closed by the manager.
func TestDemotedTargetIdlesOut(t *testing.T) {
	a, ak := pub(1)
	b, bk := pub(2)
	x := "quic://203.0.113.1:80"
	beacon := core.PeerInfo{URI: "tls://[fe80::2%eth0]:5000", RemoteAddr: "[fe80::2%eth0]:5000", Up: true, Key: bk}
	c := &model{peers: []core.PeerInfo{{URI: x, RemoteAddr: "203.0.113.1:80", Up: true, Key: ak}, anchor()}}
	mgr := New(c, "", 1, time.Minute, nil)
	mgr.Update(map[string][]string{a: {x}, b: {"quic://203.0.113.2:80"}}, nil, nil)
	now := time.Unix(100, 0)
	mgr.step(now)
	if !mgr.persistent[a] || len(c.removed) != 0 {
		t.Fatal(mgr.persistent, c.removed)
	}
	// A LAN neighbor found by multicast now fills the only slot.
	c.peers = append(c.peers, beacon)
	mgr.step(now.Add(time.Second))
	if mgr.persistent[a] || !slices.Equal(c.removed, []string{x}) {
		t.Fatal("demoted target kept its link", mgr.persistent, c.removed)
	}
	mgr.Update(map[string][]string{a: {x}, b: {"quic://203.0.113.2:80"}}, nil, nil)
	c.sessions = []core.SessionInfo{{Key: bk, TXBytes: 1}}
	for i := 2; i < 200; i++ {
		c.sessions[0].TXBytes++
		mgr.step(now.Add(time.Duration(i) * time.Second))
	}
	c.sessions = nil
	mgr.step(now.Add(400 * time.Second))
	if !slices.ContainsFunc(c.peers, func(p core.PeerInfo) bool { return p.URI == beacon.URI }) {
		t.Fatal("multicast link closed", c.removed)
	}
}

// A member's private record addresses are dialed only inside the node's own
// prefixes; public addresses and names always, bootstrap hints unfiltered.
func TestPrivateRecordAddressesStayLocal(t *testing.T) {
	m := New(&model{}, "", 0, 20*time.Second, nil)
	m.Update(nil, nil, []netip.Prefix{netip.MustParsePrefix("192.168.1.2/24"), netip.MustParsePrefix("fd00:1::5/64")})
	got := m.dialable([]string{
		"tls://192.168.1.10:80",          // own LAN
		"quic://192.168.2.10:80",         // another private network
		"tls://10.0.0.2:80",              // another private network
		"tls://100.64.0.1:80",            // carrier NAT
		"quic://[fd00:1::9]:80",          // own ULA prefix
		"quic://[fd00:2::9]:80",          // another ULA prefix
		"tls://203.0.113.5:443",          // public
		"tls://vpn.example.com:443",      // name
		"tls://[::ffff:192.168.1.10]:80", // own LAN, IPv4-mapped
		"tls://[::ffff:10.0.0.2]:80",     // another private network, IPv4-mapped
	})
	want := []string{"tls://192.168.1.10:80", "quic://[fd00:1::9]:80", "tls://203.0.113.5:443", "tls://vpn.example.com:443", "tls://[::ffff:192.168.1.10]:80"}
	if !slices.Equal(got, want) {
		t.Fatalf("dialable %v, want %v", got, want)
	}
}

// A member whose record lists only private addresses of other networks is
// not dialed; the node asks for hole punching instead. Hints stay dialable.
func TestPrivateRecordElsewhereNotDialed(t *testing.T) {
	c := &model{}
	key, k := pub(3)
	m := New(c, "", 0, 20*time.Second, nil)
	m.Update(map[string][]string{key: {"tls://10.9.0.2:80"}}, []string{"tls://10.8.0.1:80"}, []netip.Prefix{netip.MustParsePrefix("192.168.1.2/24")})
	c.peers = []core.PeerInfo{anchor()}
	c.sessions = []core.SessionInfo{{Key: k, TXBytes: 5}}
	now := time.Unix(10, 0)
	m.step(now)
	m.step(now.Add(10 * time.Second))
	for _, call := range c.calls {
		if call == "tls://10.9.0.2:80?key="+key {
			t.Fatal("dialed a private address of another network", c.calls)
		}
	}
	select {
	case got := <-m.PunchRequests():
		if got != key {
			t.Fatal("punch for", got)
		}
	default:
		t.Fatal("no punch request for a member without a dialable address")
	}
	// Without links the hints are dialed whatever their address.
	c2 := &model{}
	m2 := New(c2, "", 0, 20*time.Second, nil)
	m2.Update(nil, []string{"tls://10.8.0.1:80"}, nil)
	m2.step(now)
	if len(c2.calls) != 1 || c2.calls[0] != "tls://10.8.0.1:80" {
		t.Fatal("a private bootstrap hint was filtered", c2.calls)
	}
}

// A member whose public endpoint cools down frees its persistent slot even
// when its record also lists a private address of another network, which is
// never dialed and so never backs off.
func TestFilteredAddressKeepsNoSlot(t *testing.T) {
	c := &model{}
	key, _ := pub(4)
	m := New(c, "", 1, 20*time.Second, nil)
	public, private := "tls://203.0.113.7:80", "tls://10.9.0.2:80"
	m.Update(map[string][]string{key: {public, private}}, nil, []netip.Prefix{netip.MustParsePrefix("192.168.1.2/24")})
	now := time.Unix(10, 0)
	m.step(now)
	if !m.persistent[key] {
		t.Fatal("the member is no persistent target")
	}
	m.retry[endpointID{key, public}] = now.Add(time.Hour)
	if m.targets(map[string]bool{}, nil, now.Add(time.Second))[key] || m.persistent[key] {
		t.Fatal("a never dialed private address kept a cooling-down member's slot")
	}
}

// D-25: member A lists member V's endpoint. The call pinned to A fails and
// frees the transport URI; another caller (a punch probe, a beacon) links to V
// on it. Ending A's attempt, as a key mismatch or at its timeout, must not
// close V's link.
func TestCancelKeepsAnotherCallersLink(t *testing.T) {
	for _, upFirst := range []bool{true, false} {
		m := &model{}
		a, _ := pub(1)
		v, vk := pub(2)
		x := "quic://203.0.113.7:9000"
		mgr := New(m, "", 1, time.Minute, nil)
		mgr.Update(map[string][]string{a: {x}}, nil, nil)
		now := time.Unix(100, 0)
		mgr.step(now)
		if !slices.Equal(m.calls, []string{x + "?key=" + a}) {
			t.Fatal(m.calls)
		}
		m.peers = nil // the handshake with V's key fails the pin to A
		other, _ := url.Parse(x + "?key=" + v)
		if _, err := m.Call(other, ""); err != nil {
			t.Fatal(err)
		}
		at := now.Add(time.Second)
		if upFirst {
			m.peers[0].Up, m.peers[0].Key = true, vk
		} else {
			at = now.Add(11 * time.Second)
		}
		mgr.step(at)
		if _, ok := mgr.attempts[linkID{a, x}]; ok || len(m.removed) != 0 || !linked(m.peers, x) {
			t.Fatal("another caller's link closed", upFirst, m.removed, m.peers)
		}
	}
}

// D-27: the manager's call pinned to member A fails and frees the transport
// URI; another caller (a punch probe) dials A on the same URI with the same
// pin. Ending the manager's attempt at its timeout must not close the other
// call, which only the call id tells apart; the manager's own call it does
// remove.
func TestCancelKeepsSamePinCall(t *testing.T) {
	m := &model{}
	a, _ := pub(1)
	x := "quic://203.0.113.7:9000"
	mgr := New(m, "", 1, time.Minute, nil)
	mgr.Update(map[string][]string{a: {x}}, nil, nil)
	now := time.Unix(100, 0)
	mgr.step(now)
	own := mgr.attempts[linkID{a, x}].call
	if own == 0 || !slices.Equal(m.calls, []string{x + "?key=" + a}) {
		t.Fatal(own, m.calls)
	}
	m.peers = nil // the manager's call failed
	probe, _ := url.Parse(x + "?key=" + a)
	if _, err := m.Call(probe, ""); err != nil {
		t.Fatal(err)
	}
	mgr.step(now.Add(11 * time.Second))
	if _, ok := mgr.attempts[linkID{a, x}]; ok || len(m.removed) != 0 || !linked(m.peers, x) {
		t.Fatal("another caller's call with the same pin closed", m.removed, m.peers)
	}
	// The manager's call still holding the URI is removed at its timeout.
	m2 := &model{}
	mgr = New(m2, "", 1, time.Minute, nil)
	mgr.Update(map[string][]string{a: {x}}, nil, nil)
	mgr.step(now)
	mgr.step(now.Add(11 * time.Second))
	if !slices.Equal(m2.removed, []string{x}) || linked(m2.peers, x) {
		t.Fatal("own call kept", m2.removed, m2.peers)
	}
}

// A dial refused with ErrLinkAlreadyConfigured leaves no attempt: the link on
// the transport URI is another caller's, and the manager never cancels it.
func TestAlreadyConfiguredKeepsNoAttempt(t *testing.T) {
	m := &model{}
	a, _ := pub(1)
	x := "quic://203.0.113.7:9000"
	probe, _ := url.Parse(x + "?key=" + a)
	if _, err := m.Call(probe, ""); err != nil {
		t.Fatal(err)
	}
	mgr := New(m, "", 1, time.Minute, nil)
	mgr.Update(map[string][]string{a: {x}}, nil, nil)
	now := time.Unix(100, 0)
	mgr.step(now)
	if len(mgr.attempts) != 0 || len(m.calls) != 1 {
		t.Fatal(mgr.attempts, m.calls)
	}
	mgr.step(now.Add(11 * time.Second))
	if len(m.removed) != 0 || !linked(m.peers, x) {
		t.Fatal("another caller's link closed", m.removed, m.peers)
	}
}

// An idle link is closed by its own pin, or without one for a bootstrap hint
// that has none; a call of another key that holds the URI by the time of the
// close (the link was replaced after the sample) stays (D-25).
func TestIdleCloseMatchesPin(t *testing.T) {
	key, k := pub(1)
	other, _ := pub(2)
	uri := "quic://198.51.100.7:40000"
	for pin, closed := range map[string]bool{key: true, "": true, other: false} {
		c := &model{sessions: []core.SessionInfo{{Key: k, TXBytes: 1}}, pins: map[string]string{uri: pin}}
		mgr := New(c, "", 0, time.Minute, nil)
		mgr.Update(map[string][]string{key: {}}, nil, nil)
		now := time.Unix(100, 0)
		mgr.step(now)
		c.peers = []core.PeerInfo{{URI: uri, RemoteAddr: "198.51.100.7:40000", Up: true, Key: k}, anchor()}
		mgr.step(now.Add(time.Second))
		mgr.step(now.Add(61 * time.Second))
		if linked(c.peers, uri) == closed {
			t.Fatal("pin", pin, "closed", !linked(c.peers, uri), c.removed)
		}
	}
}
