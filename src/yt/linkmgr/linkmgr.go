// Package linkmgr schedules authenticated persistent and on-demand transport links.
package linkmgr

import (
	"context"
	"encoding/hex"
	"math/rand/v2"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/core"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/endpoints"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/invite"
)

type Core interface {
	GetPeers() []core.PeerInfo
	GetSessions() []core.SessionInfo
	CallPeer(*url.URL, string) error
	RemovePeer(*url.URL, string) error
}

type DialState struct {
	LastOK int64 `json:"last_ok"`
	Fails  int   `json:"fails"`
}
type attempt struct {
	key, endpoint string
	since         time.Time
}
type candidate struct {
	raw   string
	delay time.Duration
}
type task struct {
	candidates []candidate
	start      time.Time
	seen       map[string]bool
	pushed     map[string]bool // destination keys pushed to in this round
}
type Manager struct {
	mu                     sync.Mutex
	core                   Core
	traffic                *Traffic
	self                   string
	target                 int
	idle                   time.Duration
	records                map[string][]string
	bootstrap              []string
	local                  []netip.Prefix
	dial                   map[string]DialState
	retry                  map[string]time.Time
	attempts               map[string]attempt // transport URI (without query), as reported by GetPeers
	tasks                  map[string]*task   // empty key denotes bootstrap
	persistent             map[string]bool
	direct                 map[string]string // on-demand outgoing link URI by key
	latency                map[string]time.Duration
	rank                   map[string]uint64
	counters               map[string][2]uint64
	active                 map[string]time.Time
	lastSwap, nextSessions time.Time
	punchAfter             map[string]time.Time
	punch                  chan string
	wake                   chan struct{}
	ctx                    context.Context
	pushDue                func(key string) bool
	push                   func(ctx context.Context, u *url.URL, key string)
	pushing                map[string]bool
}

func New(c Core, self string, persistent int, idle time.Duration, cache map[string]DialState) *Manager {
	m := &Manager{
		core: c, self: self, target: persistent, idle: idle,
		dial: map[string]DialState{}, retry: map[string]time.Time{},
		attempts: map[string]attempt{}, tasks: map[string]*task{},
		persistent: map[string]bool{}, direct: map[string]string{},
		latency: map[string]time.Duration{}, rank: map[string]uint64{},
		counters: map[string][2]uint64{}, active: map[string]time.Time{},
		punchAfter: map[string]time.Time{}, punch: make(chan string, 8), wake: make(chan struct{}, 1),
		ctx: context.Background(), pushing: map[string]bool{},
	}
	for raw, s := range cache {
		if s.Fails >= 0 && invite.ValidateURI(raw) == nil {
			s.Fails = min(s.Fails, 10)
			m.dial[raw] = s
		}
	}
	return m
}

func (m *Manager) Update(records map[string][]string, hints []string, local []netip.Prefix) {
	m.mu.Lock()
	defer m.mu.Unlock()
	next := make(map[string][]string, len(records))
	for k, uris := range records {
		b, err := hex.DecodeString(k)
		if err != nil || len(b) != 32 || k == m.self {
			continue
		}
		next[k] = validURIs(uris)
		if _, ok := m.rank[k]; !ok {
			m.rank[k] = rand.Uint64()
		}
	}
	m.records = next
	m.bootstrap = validURIs(hints)
	m.local = slices.Clone(local)
	// Recompute tasks only when their endpoint list changes. Preserve pending dials
	// for unchanged transports and cancel dials removed from the signed record.
	for key, t := range m.tasks {
		current := m.bootstrap
		if key != "" {
			current = m.records[key]
		}
		same := len(t.candidates) == len(current)
		for _, c := range t.candidates {
			if !slices.Contains(current, c.raw) {
				same = false
				break
			}
		}
		if !same {
			delete(m.tasks, key)
		}
	}
	var currentPeers []core.PeerInfo
	for uri, a := range m.attempts {
		list := m.bootstrap
		if a.key != "" {
			list = m.records[a.key]
		}
		if slices.Contains(list, a.endpoint) {
			continue
		}
		if currentPeers == nil {
			currentPeers = m.core.GetPeers()
		}
		established := slices.ContainsFunc(currentPeers, func(p core.PeerInfo) bool {
			return p.URI == uri && p.Up && len(p.Key) == 32 && !p.Inbound
		})
		// Once authenticated, revocation belongs to the node. It keeps existing
		// members connected briefly to deliver the manifest that excludes them.
		if established {
			delete(m.attempts, uri)
		} else {
			m.cancel(uri)
		}
	}
	for key := range m.rank {
		if _, ok := next[key]; !ok {
			delete(m.rank, key)
			delete(m.latency, key)
			delete(m.active, key)
			delete(m.persistent, key)
			delete(m.direct, key)
			delete(m.punchAfter, key)
		}
	}
	valid := map[string]bool{}
	for _, list := range next {
		for _, uri := range list {
			valid[uri] = true
		}
	}
	for _, uri := range m.bootstrap {
		valid[uri] = true
	}
	for uri := range m.dial {
		if !valid[uri] {
			delete(m.dial, uri)
			delete(m.retry, uri)
		}
	}

	select {
	case m.wake <- struct{}{}:
	default:
	}
}
func validURIs(all []string) []string {
	var result []string
	for _, raw := range all {
		if invite.ValidateURI(raw) == nil && !slices.Contains(result, raw) {
			result = append(result, raw)
		}
	}
	return result
}
func (m *Manager) DialCache() map[string]DialState {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]DialState, len(m.dial))
	for k, v := range m.dial {
		out[k] = v
	}
	return out
}

// UseTraffic restricts session sampling to nodes exchanging actual IPv6 packets.
func (m *Manager) UseTraffic(traffic *Traffic) { m.mu.Lock(); defer m.mu.Unlock(); m.traffic = traffic }

func (m *Manager) PunchRequests() <-chan string { return m.punch }

// UsePush delivers the node's manifest before dialing while the node has no
// links (section 6.7). due reports whether key, from an endpoint record or a
// pinned hint, should get a push; push runs it. Each round of dials pushes to
// a key at most once, then dials. Unpinned hints never get a push.
func (m *Manager) UsePush(due func(key string) bool, push func(ctx context.Context, u *url.URL, key string)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pushDue, m.push = due, push
}

func (m *Manager) Run(ctx context.Context) {
	m.mu.Lock()
	m.ctx = ctx
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		for uri := range m.attempts {
			m.cancel(uri)
		}
	}()
	for {
		m.mu.Lock()
		m.step(time.Now())
		interval := time.Second
		if len(m.tasks) > 0 || len(m.attempts) > 0 {
			interval = 100 * time.Millisecond
		}
		m.mu.Unlock()
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-m.wake:
			timer.Stop()
		case <-timer.C:
		}
	}
}
func dialURI(raw, key string) *url.URL {
	u, _ := url.Parse(raw)
	if key != "" {
		q := u.Query()
		q.Set("key", key)
		u.RawQuery = q.Encode()
	}
	return u
}

// linkURI is the transport URI core reports for a dial of raw: a bootstrap
// hint may carry its own ?key= pin, which GetPeers omits.
func linkURI(raw string) string {
	u := dialURI(raw, "")
	u.RawQuery = ""
	return u.String()
}
func (m *Manager) cancel(uri string) {
	u, _ := url.Parse(uri)
	_ = m.core.RemovePeer(u, "")
	delete(m.attempts, uri)
}
func (m *Manager) candidates(uris []string) []candidate {
	out := make([]candidate, 0, len(uris))
	for _, s := range uris {
		out = append(out, candidate{raw: s})
	}
	order := func(raw string) (bool, int) {
		u, _ := url.Parse(raw)
		a, _ := netip.ParseAddr(u.Hostname())
		local := slices.ContainsFunc(m.local, func(p netip.Prefix) bool { return p.Contains(a.Unmap()) })
		return local, map[string]int{"quic": 0, "tls": 1}[u.Scheme]
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i].raw, out[j].raw
		okA, okB := m.dial[a].LastOK, m.dial[b].LastOK
		if okA != okB {
			return okA > okB
		}
		la, sa := order(a)
		lb, sb := order(b)
		if la != lb {
			return la
		}
		return sa < sb
	})
	for i := 1; i < len(out); i++ {
		_, proto := order(out[i].raw)
		delay := []time.Duration{0, 250 * time.Millisecond, time.Second}[proto]
		out[i].delay = max(out[i-1].delay, delay)
	}
	return out
}
func (m *Manager) fail(raw string, now time.Time) {
	s := m.dial[raw]
	s.Fails = min(s.Fails+1, 10)
	m.dial[raw] = s
	m.retry[raw] = now.Add(min(5*time.Minute, time.Second<<uint(s.Fails-1)))
}
func (m *Manager) sample(now time.Time) {
	if now.Before(m.nextSessions) {
		return
	}
	m.nextSessions = now.Add(10 * time.Second)
	if m.traffic != nil {
		activity := m.traffic.take()
		for _, session := range m.core.GetSessions() {
			k := hex.EncodeToString(session.Key)
			if last, ok := activity[k]; ok {
				if _, member := m.records[k]; member {
					m.active[k] = last
				}
			}
		}
		return
	}
	counters := map[string][2]uint64{}
	for _, s := range m.core.GetSessions() {
		key := hex.EncodeToString(s.Key)
		if _, ok := m.records[key]; !ok {
			continue
		}
		old := m.counters[key]
		if s.RXBytes > old[0] || s.TXBytes > old[1] {
			m.active[key] = now
		}
		counters[key] = [2]uint64{s.RXBytes, s.TXBytes}
	}
	m.counters = counters
}
func (m *Manager) step(now time.Time) {
	m.sample(now)
	peers := m.core.GetPeers()
	up := map[string]bool{}
	in := map[string]bool{}
	byURI := map[string]core.PeerInfo{}
	for _, p := range peers {
		byURI[p.URI] = p
		if !p.Up || len(p.Key) != 32 {
			continue
		}
		k := hex.EncodeToString(p.Key)
		up[k] = true
		if p.Inbound {
			in[k] = true
		}
		if p.Latency > 0 {
			m.latency[k] = p.Latency
		}
	}
	// Resolve winners before cancelling the remaining attempts.
	won := map[string]bool{}
	winners := slices.Clone(peers)
	// If multiple handshakes finish between two samples, retain the oldest.
	sort.SliceStable(winners, func(i, j int) bool { return winners[i].Uptime > winners[j].Uptime })
	for _, p := range winners {
		uri := p.URI
		a, attempted := m.attempts[uri]
		if !attempted || p.Inbound || !p.Up || len(p.Key) != 32 {
			continue
		}
		k := hex.EncodeToString(p.Key)
		if a.key != "" && k != a.key {
			m.cancel(uri)
			m.fail(a.endpoint, now)
			continue
		}
		if won[a.key] {
			m.cancel(uri)
			continue
		}
		won[a.key] = true
		m.dial[a.endpoint] = DialState{LastOK: now.Unix()}
		delete(m.retry, a.endpoint)
		delete(m.attempts, uri)
		if a.key != "" && !m.persistent[k] {
			m.direct[k] = uri
			m.active[k] = now
		}
	}
	for _, p := range peers {
		if !p.Up || p.Inbound || len(p.Key) != 32 {
			continue
		}
		key := hex.EncodeToString(p.Key)
		// A racing inbound session or another task may complete between samples.
		// Retain ownership of authenticated outgoing direct links by key and URI.
		if _, demand := m.active[key]; demand && !m.persistent[key] && m.direct[key] == "" {
			for _, raw := range m.records[key] {
				if linkURI(raw) == p.URI {
					m.direct[key] = p.URI
					break
				}
			}
		}
		if in[key] && m.self > key {
			u, _ := url.Parse(p.URI)
			_ = m.core.RemovePeer(u, "")
			delete(m.direct, key)
		}
	}
	for uri, a := range m.attempts {
		if up[a.key] || a.key == "" && len(up) > 0 {
			m.cancel(uri)
			continue
		}
		if _, exists := byURI[uri]; !exists || now.Sub(a.since) >= 10*time.Second {
			m.cancel(uri)
			m.fail(a.endpoint, now)
		}
	}
	for k := range m.tasks {
		if up[k] || k == "" && len(up) > 0 {
			delete(m.tasks, k)
		}
	}
	desired := m.targets(up, peers, now)
	for key, last := range m.active {
		if m.persistent[key] {
			continue
		}
		if now.Sub(last) >= m.idle {
			if uri, ok := m.direct[key]; ok {
				u, _ := url.Parse(uri)
				_ = m.core.RemovePeer(u, "")
				delete(m.direct, key)
			}
			delete(m.active, key)
			continue
		}
		if !up[key] {
			desired[key] = true
		}
	}
	if len(up) == 0 && len(m.bootstrap) > 0 {
		desired[""] = true
	}
	for key := range m.tasks {
		if !desired[key] {
			delete(m.tasks, key)
			for uri, a := range m.attempts {
				if a.key == key {
					m.cancel(uri)
				}
			}
		}
	}
	for key := range desired {
		if up[key] {
			continue
		}
		uris := m.records[key]
		if key == "" {
			uris = m.bootstrap
		}
		if len(uris) == 0 {
			m.requestPunch(key, now)
			continue
		}
		if _, ok := m.tasks[key]; !ok {
			m.tasks[key] = &task{candidates: m.candidates(uris), start: now, seen: map[string]bool{}, pushed: map[string]bool{}}
		}
	}
	for key, t := range m.tasks {
		m.runTask(key, t, len(up) == 0, now)
	}
}
func (m *Manager) targets(up map[string]bool, peers []core.PeerInfo, now time.Time) map[string]bool {
	desired := map[string]bool{}
	var candidates []string
	for k, list := range m.records {
		if slices.ContainsFunc(list, endpoints.Public) && (up[k] || slices.ContainsFunc(list, func(raw string) bool { return !now.Before(m.retry[raw]) })) {
			candidates = append(candidates, k)
		}
	}
	sort.Slice(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		la, lb := m.latency[a], m.latency[b]
		if la != lb {
			return la != 0 && (lb == 0 || la < lb)
		}
		return m.rank[a] < m.rank[b]
	})

	// Link-local multicast discoveries count toward the persistent target.
	beacons := map[string]bool{}
	for _, p := range peers {
		host, _, _ := net.SplitHostPort(p.RemoteAddr)
		a, _ := netip.ParseAddr(host)
		if p.Up && len(p.Key) == 32 && a.IsLinkLocalUnicast() {
			beacons[hex.EncodeToString(p.Key)] = true
		}
	}
	target := max(0, m.target-len(beacons))
	// Keep the best existing eligible targets, then use spare slots for other
	// live connections before dialing. Cooling-down targets free their slot.
	keep := map[string]bool{}
	for _, key := range candidates {
		if len(keep) < target && m.persistent[key] && !beacons[key] {
			keep[key] = true
		}
	}
	m.persistent = keep

	for _, k := range candidates {
		if len(m.persistent) >= target {
			break
		}
		if !beacons[k] && up[k] {
			m.persistent[k] = true
		}
	}
	for _, k := range candidates {
		if len(m.persistent) >= target {
			break
		}
		if !beacons[k] {
			m.persistent[k] = true
		}
	}
	if m.lastSwap.IsZero() {
		m.lastSwap = now
	}
	if now.Sub(m.lastSwap) >= 10*time.Minute {
		m.lastSwap = now
		var worst string
		for k := range m.persistent {
			if m.latency[k] > m.latency[worst] {
				worst = k
			}
		}
		for _, k := range candidates {
			if worst != "" && !m.persistent[k] && !beacons[k] && m.latency[k] > 0 && m.latency[k] < 7*m.latency[worst]/10 {
				delete(m.persistent, worst)
				m.persistent[k] = true
				for _, p := range peers {
					if !p.Inbound && p.Up && hex.EncodeToString(p.Key) == worst {
						m.direct[worst] = p.URI
						if _, active := m.active[worst]; !active {
							m.active[worst] = now.Add(-m.idle)
						}
					}
				}
				break
			}
		}
	}
	for k := range m.persistent {
		desired[k] = true
	}
	return desired
}
func (m *Manager) runTask(key string, t *task, lonely bool, now time.Time) {
	waiting := false
	eligible := false
	for _, c := range t.candidates {
		if t.seen[c.raw] || now.Before(m.retry[c.raw]) {
			continue
		}
		eligible = true
		if now.Sub(t.start) < c.delay || len(m.attempts) >= 8 {
			waiting = true
			continue
		}
		uri := linkURI(c.raw)
		if _, used := m.attempts[uri]; used {
			waiting = true
			continue
		}
		if lonely && m.pushFirst(t, key, c.raw) {
			waiting = true
			continue
		}
		t.seen[c.raw] = true
		err := m.core.CallPeer(dialURI(c.raw, key), "")
		if err != nil {
			m.fail(c.raw, now)
			continue
		}
		m.attempts[uri] = attempt{key, c.raw, now}
	}
	if waiting {
		return
	}
	for _, a := range m.attempts {
		if a.key == key {
			return
		}
	}
	if eligible {
		return
	}
	m.requestPunch(key, now)
	delete(m.tasks, key)
}

// pushFirst starts or awaits the push to the destination of raw and reports
// whether its dial must wait for it. A destination gets at most one push per
// round of dials, so a failed push is retried only with the dial backoff.
func (m *Manager) pushFirst(t *task, key, raw string) bool {
	if key == "" {
		key = dialURI(raw, "").Query().Get("key")
	}
	if b, err := hex.DecodeString(key); err != nil || len(b) != 32 || m.push == nil {
		return false
	}
	if m.pushing[key] {
		return true
	}
	if t.pushed[key] || !m.pushDue(key) {
		return false
	}
	t.pushed[key] = true
	m.pushing[key] = true
	go func(ctx context.Context, push func(context.Context, *url.URL, string)) {
		push(ctx, dialURI(raw, ""), key)
		m.mu.Lock()
		delete(m.pushing, key)
		m.mu.Unlock()
		select {
		case m.wake <- struct{}{}:
		default:
		}
	}(m.ctx, m.push)
	return true
}

func (m *Manager) requestPunch(key string, now time.Time) {
	if _, active := m.active[key]; active && key != "" && !now.Before(m.punchAfter[key]) {
		select {
		case m.punch <- key:
			m.punchAfter[key] = now.Add(2 * time.Minute)
		default:
		}
	}
}
