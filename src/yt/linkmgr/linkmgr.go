package linkmgr

import (
	"context"
	"encoding/hex"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/core"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/endpoints"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/invite"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/wirelimits"
)

type Core interface {
	GetPeers() []core.PeerInfo
	GetSessions() []core.SessionInfo
	// Call dials once and returns the id of the call; the zero id, with
	// ErrLinkAlreadyConfigured, when the transport URI holds another link.
	Call(*url.URL, string) (core.CallID, error)
	// RemoveCall removes only the call with that id: the transport URI may
	// hold another caller's link by then, even to the same key (D-25, D-27).
	RemoveCall(*url.URL, string, core.CallID) error
	// RemovePinnedCall removes the outbound link on the URI if its call was
	// pinned to the same keys, whoever added it. The manager never removes a
	// link by transport URI alone.
	RemovePinnedCall(*url.URL, string) error
}

type DialState struct {
	LastOK int64 `json:"last_ok"`
	Fails  int   `json:"fails"`
}

// endpointID names the dial state of one endpoint as used for one member: an
// endpoint listed by two members has two states, so a member cannot spend the
// backoff of another member's endpoint (S-02). key is empty for a bootstrap
// hint, raw is the endpoint or hint URI as listed.
type endpointID struct{ key, raw string }

// String is the endpoint's key in peers.cache: "<member key> <URI>", or the
// hint URI alone. A URI holds no space, so the form parses back unambiguously.
func (e endpointID) String() string {
	if e.key == "" {
		return e.raw
	}
	return e.key + " " + e.raw
}

func parseEndpointID(s string) (endpointID, bool) {
	key, raw, pinned := strings.Cut(s, " ")
	if !pinned {
		key, raw = "", s
	} else if b, err := hex.DecodeString(key); err != nil || len(b) != 32 {
		return endpointID{}, false
	}
	return endpointID{key, raw}, invite.ValidateURI(raw) == nil
}

// linkID names a dial in flight: the member key it is pinned to (empty for an
// unpinned or self-pinned hint) and the transport URI core reports for it.
// Core holds one link per transport URI, so at most one dial per URI is in
// flight whatever the key ([Manager.busy]).
type linkID struct{ key, uri string }

// RecordInterval is the shortest time between two endpoint lists of one
// member that the manager uses (section 6.3). A node issues its own record
// at most once per 10 s, so an honest member is not slowed down.
const RecordInterval = 10 * time.Second

// The dial budget of one member: a burst of one round over a full record,
// then one dial per memberRefill (S-01).
const (
	memberBurst  = wirelimits.MaxEndpoints
	memberRefill = 15 * time.Second
)

// member is the dial state of one member that survives changes of its
// endpoint list, so a member reissuing its record with new addresses gets
// neither fresh backoff nor fresh budget (S-01).
type member struct {
	adopted time.Time // when its current endpoint list was taken
	fails   int       // failed backoff periods in a row
	next    time.Time // no round of dials starts before
	tokens  float64   // dial budget
	filled  time.Time // when tokens was last refilled
}

func (m *Manager) member(key string) *member {
	ms := m.members[key]
	if ms == nil {
		ms = &member{tokens: memberBurst}
		m.members[key] = ms
	}
	return ms
}

// spend takes one dial from the budget of key, if any is left.
func (m *Manager) spend(key string, now time.Time) bool {
	ms := m.member(key)
	if !ms.filled.IsZero() {
		ms.tokens = min(memberBurst, ms.tokens+float64(now.Sub(ms.filled))/float64(memberRefill))
	}
	ms.filled = now
	if ms.tokens < 1 {
		return false
	}
	ms.tokens--
	return true
}

// ready reports whether a new round of dials to key may start.
func (m *Manager) ready(key string, now time.Time) bool {
	ms := m.members[key]
	return ms == nil || !now.Before(ms.next)
}

// backoff is the exponential backoff after the given number of failures in
// a row, up to five minutes, plus up to a quarter of random jitter so nodes
// do not retry in step.
func backoff(fails int) time.Duration {
	d := min(5*time.Minute, time.Second<<uint(min(fails, 10)-1))
	return d + rand.N(d/4)
}

type attempt struct {
	endpoint string
	since    time.Time
	call     core.CallID // core's id of this dial, for [Manager.cancel]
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
	records                map[string][]string // endpoint lists in use
	incoming               map[string][]string // endpoint lists from the last Update
	members                map[string]*member
	bootstrap              []string
	local                  []netip.Prefix
	dial                   map[endpointID]DialState
	retry                  map[endpointID]time.Time
	attempts               map[linkID]attempt
	tasks                  map[string]*task // empty key denotes bootstrap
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
		records: map[string][]string{}, incoming: map[string][]string{}, members: map[string]*member{},
		dial: map[endpointID]DialState{}, retry: map[endpointID]time.Time{},
		attempts: map[linkID]attempt{}, tasks: map[string]*task{},
		persistent: map[string]bool{}, direct: map[string]string{},
		latency: map[string]time.Duration{}, rank: map[string]uint64{},
		counters: map[string][2]uint64{}, active: map[string]time.Time{},
		punchAfter: map[string]time.Time{}, punch: make(chan string, 8), wake: make(chan struct{}, 1),
		ctx: context.Background(), pushing: map[string]bool{},
	}
	for name, s := range cache {
		if id, ok := parseEndpointID(name); ok && s.Fails >= 0 {
			s.Fails = min(s.Fails, 10)
			m.dial[id] = s
		}
	}
	return m
}

// Update hands the manager the members' endpoint lists, the bootstrap hints
// and the prefixes of the node's own interfaces. A member that left is
// forgotten at once; a member's changed list is used from the next step, but
// at most once per [RecordInterval].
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
	m.incoming = next
	m.local = slices.Clone(local)
	for key := range m.rank {
		if _, ok := next[key]; !ok {
			m.forget(key)
		}
	}
	if hints := validURIs(hints); !slices.Equal(hints, m.bootstrap) {
		m.bootstrap = hints
		m.changed("")
	}
	// Dial state loaded from peers.cache for keys and hints no longer known.
	m.prune(func(id endpointID) bool {
		if id.key == "" {
			return !slices.Contains(m.bootstrap, id.raw)
		}
		_, ok := next[id.key]
		return !ok
	})
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// adopt takes the members' new endpoint lists from the last [Manager.Update]:
// a new member's list at once, a changed list once [RecordInterval] has
// passed since the member's list last changed, so a member reissuing its
// record cannot make the node recompute its dials more often. The first round
// over an adopted list starts at once, whatever the member's backoff: a member
// back with a new address is dialed without waiting minutes for it, and its
// dial budget and RecordInterval still bound the dials of a churning record.
// The member's failure count stays, so the next failure backs off further.
func (m *Manager) adopt(now time.Time) {
	for key, list := range m.incoming {
		current, known := m.records[key]
		if known && slices.Equal(current, list) {
			continue
		}
		ms := m.member(key)
		if known && now.Sub(ms.adopted) < RecordInterval {
			continue
		}
		m.records[key] = list
		ms.adopted = now
		if ms.next.After(now) {
			ms.next = now
		}
		m.changed(key)
	}
}

// changed applies a new endpoint list of key (empty for the hints): the
// round restarts on the new list, dials to endpoints that left it are
// cancelled and their dial state is dropped. The member's own state
// ([member]) stays.
func (m *Manager) changed(key string) {
	list := m.bootstrap
	if key != "" {
		list = m.records[key]
	}
	if t, ok := m.tasks[key]; ok {
		same := len(t.candidates) == len(list)
		for _, c := range t.candidates {
			if !slices.Contains(list, c.raw) {
				same = false
				break
			}
		}
		if !same {
			delete(m.tasks, key)
		}
	}
	m.dropAttempts(key, func(raw string) bool { return !slices.Contains(list, raw) })
	m.prune(func(id endpointID) bool { return id.key == key && !slices.Contains(list, id.raw) })
}

// prune drops the dial state of the endpoints drop selects.
func (m *Manager) prune(drop func(endpointID) bool) {
	for id := range m.dial {
		if drop(id) {
			delete(m.dial, id)
		}
	}
	for id := range m.retry {
		if drop(id) {
			delete(m.retry, id)
		}
	}
}

// forget drops every state of a member that left the records.
func (m *Manager) forget(key string) {
	m.dropAttempts(key, func(string) bool { return true })
	delete(m.records, key)
	delete(m.tasks, key)
	delete(m.members, key)
	delete(m.rank, key)
	delete(m.latency, key)
	delete(m.active, key)
	delete(m.persistent, key)
	delete(m.direct, key)
	delete(m.punchAfter, key)
	m.prune(func(id endpointID) bool { return id.key == key })
}

// dropAttempts stops tracking the dials of key to the endpoints drop selects.
// A pending dial is cancelled. An authenticated link is left alone: once
// authenticated, revocation belongs to the node, which keeps a removed member
// linked briefly to deliver the manifest that excludes it.
func (m *Manager) dropAttempts(key string, drop func(raw string) bool) {
	var peers []core.PeerInfo
	for id, a := range m.attempts {
		if id.key != key || !drop(a.endpoint) {
			continue
		}
		if peers == nil {
			peers = m.core.GetPeers()
		}
		established := slices.ContainsFunc(peers, func(p core.PeerInfo) bool {
			return p.URI == id.uri && p.Up && len(p.Key) == 32 && !p.Inbound
		})
		if established {
			delete(m.attempts, id)
		} else {
			m.cancel(id)
		}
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
	for id, v := range m.dial {
		out[id.String()] = v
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
		for id := range m.attempts {
			m.cancel(id)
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

// cancel ends an attempt. It removes only the call it added, by its id: when
// that call failed, another caller may have dialed the same transport URI
// since, for another key or the same one (D-25, D-27).
func (m *Manager) cancel(id linkID) {
	a := m.attempts[id]
	_ = m.core.RemoveCall(dialURI(a.endpoint, id.key), "", a.call)
	delete(m.attempts, id)
}

// removeLink closes the outgoing link to key on transport URI uri, whoever
// made it, and no other caller's link there (D-25). Every call to a member is
// pinned to its key, except a bootstrap hint without a pin, which is tried
// second. A bootstrap hint pinned to several keys matches neither try and
// stays up: its link is to an authenticated member, and removing that
// member closes its links by key.
func (m *Manager) removeLink(uri, key string) {
	if err := m.core.RemovePinnedCall(dialURI(uri, key), ""); errors.Is(err, core.ErrLinkNotConfigured) {
		_ = m.core.RemovePinnedCall(dialURI(uri, ""), "")
	}
}

// busy reports whether a dial to the transport URI is in flight for any key.
func (m *Manager) busy(uri string) bool {
	for id := range m.attempts {
		if id.uri == uri {
			return true
		}
	}
	return false
}

// dialable keeps the endpoints of a member's record that may be dialed: a
// public address or name, or a private address inside one of the node's own
// prefixes, as punch candidates (section 6.6). A record may list any
// address, and a private one elsewhere means some other network than the
// member's; bootstrap hints are the admin's choice and are not filtered.
func (m *Manager) dialable(uris []string) []string {
	var out []string
	for _, raw := range uris {
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		a, err := netip.ParseAddr(u.Hostname())
		if endpoints.Public(raw) || err == nil && slices.ContainsFunc(m.local, func(p netip.Prefix) bool { return p.Contains(a.Unmap()) }) {
			out = append(out, raw)
		}
	}
	return out
}

// candidates orders the endpoints of key (empty for the hints) for one round.
func (m *Manager) candidates(key string, uris []string) []candidate {
	type ranked struct {
		candidate
		lastOK int64
		local  bool
		proto  int
	}
	list := make([]ranked, 0, len(uris))
	for _, raw := range uris {
		u, _ := url.Parse(raw)
		a, _ := netip.ParseAddr(u.Hostname())
		list = append(list, ranked{
			candidate: candidate{raw: raw},
			lastOK:    m.dial[endpointID{key, raw}].LastOK,
			local:     slices.ContainsFunc(m.local, func(p netip.Prefix) bool { return p.Contains(a.Unmap()) }),
			proto:     map[string]int{"quic": 0, "tls": 1}[u.Scheme],
		})
	}
	sort.SliceStable(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if a.lastOK != b.lastOK {
			return a.lastOK > b.lastOK
		}
		if a.local != b.local {
			return a.local
		}
		return a.proto < b.proto
	})
	out := make([]candidate, len(list))
	for i, r := range list {
		out[i] = r.candidate
		if i > 0 {
			delay := []time.Duration{0, 250 * time.Millisecond, time.Second}[r.proto]
			out[i].delay = max(out[i-1].delay, delay)
		}
	}
	return out
}

// fail backs off the endpoint and its member. The member's failures count
// at most once per backoff period, so the dials of one round over many
// endpoints raise its backoff by one step. A changed endpoint list ends the
// member's backoff ([Manager.adopt]).
func (m *Manager) fail(id endpointID, now time.Time) {
	s := m.dial[id]
	s.Fails = min(s.Fails+1, 10)
	m.dial[id] = s
	m.retry[id] = now.Add(backoff(s.Fails))
	if ms := m.members[id.key]; id.key != "" && ms != nil && !now.Before(ms.next) {
		ms.fails = min(ms.fails+1, 10)
		ms.next = now.Add(backoff(ms.fails))
	}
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
	m.adopt(now)
	m.sample(now)
	peers := m.core.GetPeers()
	up := map[string]bool{}
	in := map[string]bool{}
	byURI := map[string]core.PeerInfo{}
	wide := map[peerID]bool{}
	for _, p := range peers {
		byURI[p.URI] = p
		if !p.Up || len(p.Key) != 32 {
			continue
		}
		if !linkLocal(p) {
			wide[peerID{p.URI, p.Inbound}] = true
		}
		k := hex.EncodeToString(p.Key)
		up[k] = true
		// A linked member is reachable: its next outage starts a fresh backoff.
		if ms := m.members[k]; ms != nil {
			ms.fails, ms.next = 0, time.Time{}
		}
		if p.Inbound {
			in[k] = true
		}
		if p.Latency > 0 {
			m.latency[k] = p.Latency
		}
	}
	// Resolve winners before cancelling the remaining attempts.
	won := map[string]bool{}
	var winners []linkID
	for id := range m.attempts {
		if p, ok := byURI[id.uri]; ok && !p.Inbound && p.Up && len(p.Key) == 32 {
			winners = append(winners, id)
		}
	}
	// If multiple handshakes finish between two samples, retain the oldest.
	sort.Slice(winners, func(i, j int) bool {
		a, b := byURI[winners[i].uri], byURI[winners[j].uri]
		if a.Uptime != b.Uptime {
			return a.Uptime > b.Uptime
		}
		return winners[i].uri < winners[j].uri
	})
	for _, id := range winners {
		a := m.attempts[id]
		k := hex.EncodeToString(byURI[id.uri].Key)
		ep := endpointID{id.key, a.endpoint}
		if id.key != "" && k != id.key {
			m.cancel(id)
			m.fail(ep, now)
			continue
		}
		if won[id.key] {
			m.cancel(id)
			continue
		}
		won[id.key] = true
		m.dial[ep] = DialState{LastOK: now.Unix()}
		delete(m.retry, ep)
		delete(m.attempts, id)
		if id.key != "" && !m.persistent[k] {
			m.direct[k] = id.uri
			m.active[k] = now
		}
	}
	for _, p := range peers {
		if !p.Up || p.Inbound || len(p.Key) != 32 {
			continue
		}
		key := hex.EncodeToString(p.Key)
		// An outgoing link to a member with traffic that is no persistent
		// target is an on-demand link, whoever made it: a task, a racing
		// task, hole punching to an observed address (R-09).
		if _, demand := m.active[key]; demand && !m.persistent[key] && m.direct[key] == "" && ownable(p) {
			m.direct[key] = p.URI
		}
		if in[key] && m.self > key {
			m.removeLink(p.URI, key)
			delete(m.direct, key)
			delete(wide, peerID{p.URI, false})
		}
	}
	for id, a := range m.attempts {
		if up[id.key] || id.key == "" && len(up) > 0 {
			m.cancel(id)
			continue
		}
		if _, exists := byURI[id.uri]; !exists || now.Sub(a.since) >= 10*time.Second {
			m.cancel(id)
			m.fail(endpointID{id.key, a.endpoint}, now)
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
			if m.closeIdle(key, peers, wide) {
				delete(m.direct, key)
				delete(m.active, key)
			}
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
			for id := range m.attempts {
				if id.key == key {
					m.cancel(id)
				}
			}
		}
	}
	for key := range desired {
		if up[key] {
			continue
		}
		uris := m.dialable(m.records[key])
		if key == "" {
			uris = m.bootstrap
		}
		if len(uris) == 0 {
			m.requestPunch(key, now)
			continue
		}
		if _, ok := m.tasks[key]; !ok {
			if key != "" && !m.ready(key, now) {
				m.requestPunch(key, now)
				continue
			}
			m.tasks[key] = &task{candidates: m.candidates(key, uris), start: now, seen: map[string]bool{}, pushed: map[string]bool{}}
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
		ready := func(raw string) bool { return !now.Before(m.retry[endpointID{k, raw}]) }
		// Readiness counts only addresses step would dial: a filtered one
		// never backs off and would keep a cooling-down member's slot.
		if slices.ContainsFunc(list, endpoints.Public) && (up[k] || m.ready(k, now) && slices.ContainsFunc(m.dialable(list), ready)) {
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
	before := m.persistent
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
				break
			}
		}
	}
	for k := range before {
		if !m.persistent[k] {
			m.demote(k, peers, now)
		}
	}
	for k := range m.persistent {
		desired[k] = true
	}
	return desired
}

// demote hands the outgoing link of a former persistent target to the
// on-demand links: it is closed at once unless the member has traffic, then
// when the traffic stops (R-09).
func (m *Manager) demote(key string, peers []core.PeerInfo, now time.Time) {
	if m.direct[key] == "" {
		for _, p := range peers {
			if ownable(p) && hex.EncodeToString(p.Key) == key {
				m.direct[key] = p.URI
				break
			}
		}
	}
	if _, active := m.active[key]; m.direct[key] != "" && !active {
		m.active[key] = now.Add(-m.idle)
	}
}

// peerID names a link in GetPeers: an inbound and an outgoing link may
// report the same URI.
type peerID struct {
	uri     string
	inbound bool
}

// closeIdle closes the on-demand links to key once its traffic stopped:
// every authenticated outgoing link to it, not only the one in direct, so a
// second link (a task dial and a punch probe both succeeding) does not
// outlive the traffic. wide holds the node's up non-link-local links and
// loses the closed ones. The node's last one is never closed: without it the
// node would dial its bootstrap hints at once and so flap once per idle
// period, losing gossip in each gap. Such a link stays, in direct and still
// idle, and is closed once another link comes up. closeIdle reports whether
// every link to key is closed.
func (m *Manager) closeIdle(key string, peers []core.PeerInfo, wide map[peerID]bool) bool {
	var own []core.PeerInfo
	for _, p := range peers {
		if ownable(p) && hex.EncodeToString(p.Key) == key {
			own = append(own, p)
		}
	}
	if uri := m.direct[key]; uri != "" && !slices.ContainsFunc(own, func(p core.PeerInfo) bool { return p.URI == uri }) {
		// The link went down or is link-local: stop core from redialing it.
		// The URI may hold another member's link by now (D-25).
		m.removeLink(uri, key)
	}
	// The newest links go first, so the one kept is the oldest.
	sort.Slice(own, func(i, j int) bool { return own[i].Uptime < own[j].Uptime })
	for _, p := range own {
		id := peerID{p.URI, false}
		if wide[id] && len(wide) == 1 {
			m.direct[key] = p.URI
			return false
		}
		m.removeLink(p.URI, key)
		delete(wide, id)
	}
	return true
}

// linkLocal reports whether p runs over a link-local address, as the links of
// multicast discovery do.
func linkLocal(p core.PeerInfo) bool {
	host, _, _ := net.SplitHostPort(p.RemoteAddr)
	a, _ := netip.ParseAddr(host)
	return a.IsLinkLocalUnicast()
}

// ownable reports whether p is an authenticated outgoing link the manager
// may close when idle. Link-local links belong to multicast discovery.
func ownable(p core.PeerInfo) bool {
	return p.Up && !p.Inbound && len(p.Key) == 32 && !linkLocal(p)
}
func (m *Manager) runTask(key string, t *task, lonely bool, now time.Time) {
	waiting := false
	eligible := false
	for _, c := range t.candidates {
		ep := endpointID{key, c.raw}
		if t.seen[c.raw] || now.Before(m.retry[ep]) {
			continue
		}
		eligible = true
		if now.Sub(t.start) < c.delay || len(m.attempts) >= 8 {
			waiting = true
			continue
		}
		uri := linkURI(c.raw)
		if m.busy(uri) {
			waiting = true
			continue
		}
		if lonely && m.pushFirst(t, key, c.raw) {
			waiting = true
			continue
		}
		if key != "" && !m.spend(key, now) {
			waiting = true
			continue
		}
		t.seen[c.raw] = true
		call, err := m.core.Call(dialURI(c.raw, key), "")
		// Core already holds a link on this transport URI, to whichever key:
		// the endpoint was not dialed, so it neither failed nor succeeded. It
		// waits as long as a dial would, without a backoff step, and no
		// attempt is kept: the link is another caller's, not ours to cancel.
		if errors.Is(err, core.ErrLinkAlreadyConfigured) {
			m.retry[ep] = now.Add(10 * time.Second)
			if key != "" {
				m.members[key].tokens++
			}
			continue
		}
		if err != nil {
			m.fail(ep, now)
			continue
		}
		m.attempts[linkID{key, uri}] = attempt{c.raw, now, call}
	}
	if waiting {
		return
	}
	for id := range m.attempts {
		if id.key == key {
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
