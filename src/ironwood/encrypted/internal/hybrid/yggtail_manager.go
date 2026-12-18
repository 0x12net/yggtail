package hybrid

import (
	"bytes"
	"crypto/hmac"
	"sync"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
)

const (
	managerTick      = 25 * time.Millisecond
	managerPeerLimit = 1024
	pendingTimeout   = 15 * time.Second
	pendingPeers     = 64 // peers with waiting datagrams, one MTU each
	pendingDatagrams = 16 // per peer, within its MTU
	// After a locally initiated setup attempt expires, the next one to that
	// peer waits setupBackoffBase, doubling per consecutive failure up to
	// setupBackoffCap. Any confirmed epoch resets it.
	setupBackoffBase = time.Second
	setupBackoffCap  = 16 * time.Second
)

func setupBackoff(failures int) time.Duration {
	delay := setupBackoffBase
	for i := 1; i < failures && delay < setupBackoffCap; i++ {
		delay *= 2
	}
	return min(delay, setupBackoffCap)
}

type SessionSnapshot struct {
	Peer   types.NodeID
	Since  time.Time
	RX, TX uint64
}

type managerPeer struct {
	epochs      EpochSet
	attempt     *Attempt
	acks        []cachedAck
	cookies     PeerCookieBudget
	probeParent EpochID
	seenProbes  [16]EpochID
	probeCount  int
	pending     [][]byte // at most one MTU in total
	demand      time.Time
	rx, tx      uint64
	// Consecutive expired local setup attempts and the earliest next start.
	setupFailures int
	setupRetry    time.Time
}

type cachedAck struct {
	cache *AckCache
	mode  byte
}

type emission struct {
	id      types.NodeID
	packet  []byte
	deliver bool
	plain   []byte
}

// Manager serializes state transitions. Expensive key operations run in a
// separate bounded queue; responses are published only after revalidation.
type Manager struct {
	mu            sync.Mutex
	identity      types.NodeIdentity
	local         types.NodeID
	policy        func(types.NodeID, bool, []byte) bool
	send, deliver func(types.NodeID, []byte)
	mtu           int
	cookies       *CookieService
	limits        *Limits
	peers         map[types.NodeID]*managerPeer
	pending       int
	closed        bool
	stop, done    chan struct{}
	workers       sync.WaitGroup
	outputs       sync.WaitGroup
	now           func() time.Time
}

func NewManager(identity types.NodeIdentity, policy func(types.NodeID, bool, []byte) bool, send, deliver func(types.NodeID, []byte)) *Manager {
	local, _ := identity.Suite().ID(identity.PublicBytes())
	m := &Manager{identity: identity, local: local, policy: policy, send: send, deliver: deliver, mtu: 128 * 1024,
		cookies: NewCookieService(), limits: NewLimits(), peers: make(map[types.NodeID]*managerPeer),
		stop: make(chan struct{}), done: make(chan struct{}), now: time.Now}
	go m.loop()
	return m
}

func (m *Manager) SetMTU(mtu int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if mtu > 0 {
		m.mtu = mtu
	}
}

func (m *Manager) allowed(id types.NodeID, outgoing bool, plain []byte) bool {
	return id != m.local && m.policy != nil && m.policy(id, outgoing, plain)
}

func (m *Manager) peer(id types.NodeID) *managerPeer {
	if p := m.peers[id]; p != nil {
		return p
	}
	if len(m.peers) >= managerPeerLimit {
		return nil
	}
	p := new(managerPeer)
	m.peers[id] = p
	return p
}

func (m *Manager) output(out []emission) {
	if len(out) == 0 {
		return
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		for _, item := range out {
			clear(item.plain)
			if item.deliver {
				clear(item.packet)
			}
		}
		return
	}
	m.outputs.Add(1)
	m.mu.Unlock()
	defer m.outputs.Done()
	for _, item := range out {
		m.mu.Lock()
		allowed := !m.closed
		m.mu.Unlock()
		if item.deliver {
			if allowed && m.allowed(item.id, false, nil) && m.allowed(item.id, false, item.packet) {
				m.deliver(item.id, item.packet)
			}
			clear(item.packet)
		} else if allowed && m.allowed(item.id, true, nil) &&
			(item.plain == nil || m.allowed(item.id, true, item.plain)) {
			m.send(item.id, item.packet)
		}
		clear(item.plain)
	}
}
func wireOutput(id types.NodeID, packet []byte) []emission {
	if len(packet) == 0 {
		return nil
	}
	return []emission{{id: id, packet: packet}}
}

func (m *Manager) loop() {
	ticker := time.NewTicker(managerTick)
	defer ticker.Stop()
	defer close(m.done)
	for {
		select {
		case <-m.stop:
			return
		case <-ticker.C:
			m.mu.Lock()
			if m.closed {
				m.mu.Unlock()
				return
			}
			now := m.now()
			out := m.advanceAll(now)
			m.dispatch()
			m.mu.Unlock()
			m.output(out)
		}
	}
}

// dispatch starts at most two jobs in each partition. The job closure owns
// its immutable inputs and calls completeWorker exactly once.
func (m *Manager) dispatch() {
	if m.closed {
		return
	}
	for _, mode := range []byte{setup, rekey} {
		for {
			_, job, ok := m.limits.Next(mode)
			if !ok {
				break
			}
			m.workers.Add(1)
			go func() { defer m.workers.Done(); job() }()
		}
	}
}

func (m *Manager) completeWorker(id types.NodeID) {
	m.limits.Complete(id)
	m.dispatch()
}

func (m *Manager) clearPending(p *managerPeer) {
	if p.pending != nil {
		for _, plain := range p.pending {
			clear(plain)
		}
		p.pending = nil
		m.pending--
	}
}

// hold keeps a datagram until the session is up. Several small ones may wait:
// gossip sends more than one message as soon as a link comes up.
func (m *Manager) hold(p *managerPeer, plain []byte) bool {
	size := len(plain)
	for _, waiting := range p.pending {
		size += len(waiting)
	}
	if size > m.mtu || len(p.pending) >= pendingDatagrams || p.pending == nil && m.pending >= pendingPeers {
		return false
	}
	if p.pending == nil {
		m.pending++
	}
	p.pending = append(p.pending, bytes.Clone(plain))
	return true
}

func (m *Manager) endAttempt(id types.NodeID, p *managerPeer) {
	if p.attempt != nil {
		p.attempt.Discard()
		p.attempt = nil
		m.limits.ReleaseCandidate(id)
	}
	m.limits.CancelQueued(id)
}

func (m *Manager) remove(id types.NodeID, p *managerPeer) {
	m.endAttempt(id, p)
	m.clearPending(p)
	p.epochs.Discard()
	delete(m.peers, id)
}

func (m *Manager) demand(now time.Time, p *managerPeer) bool {
	return !p.demand.IsZero() && now.Sub(p.demand) < pendingTimeout
}

// start sends a Probe for a new local attempt. The attempt reserves a
// candidate slot only when its Cookie arrives (queueCookie): an unreachable
// destination never answers and so never holds a slot. The per-peer state cap
// bounds waiting attempts; their retries use the cached-retransmit budget.
func (m *Manager) start(now time.Time, id types.NodeID, p *managerPeer, mode byte) []emission {
	if p.attempt != nil || !m.allowed(id, true, nil) {
		return nil
	}
	if mode == setup && now.Before(p.setupRetry) {
		return nil
	}
	var epoch EpochID
	var parent *Parent
	if mode == rekey {
		parent = p.epochs.Parent()
		if parent == nil {
			return nil
		}
		epoch = parent.ID
	}
	h := NewHeader(m.local, id, epoch)
	a := NewAttempt(now, h, m.local)
	packet, err := MarshalFlight(h, h.Probe(), parent)
	if a == nil || err != nil {
		return nil
	}
	p.attempt = a
	a.RecordFlight(now, nil, packet, cookie)
	return wireOutput(id, packet)
}

func (m *Manager) advance(now time.Time, id types.NodeID, p *managerPeer, prospective int, demand bool) []emission {
	var out []emission
	if !m.allowed(id, true, nil) && !m.allowed(id, false, nil) {
		m.remove(id, p)
		return nil
	}
	retained := p.acks[:0]
	for _, entry := range p.acks {
		if !entry.cache.Expired(now) {
			retained = append(retained, entry)
		}
	}
	clear(p.acks[len(retained):])
	p.acks = retained
	if !m.demand(now, p) {
		m.clearPending(p)
	}
	if a := p.attempt; a != nil && a.Expired(now) {
		mode, local := a.Header.Mode, a.Header.Initiator == m.local
		m.endAttempt(id, p)
		if mode == rekey && p.epochs.Current != nil {
			p.epochs.Current.Lifetime.RekeyFailed(now)
		}
		if mode == setup && local {
			p.setupFailures++
			p.setupRetry = now.Add(setupBackoff(p.setupFailures))
		}
	}
	action := p.epochs.Tick(now, prospective, demand || m.demand(now, p))
	if action.DisableSend && p.attempt != nil && p.attempt.Header.Mode == rekey {
		m.endAttempt(id, p)
	}
	if action.StartSetup {
		out = append(out, m.start(now, id, p, setup)...)
	}
	if action.StartRekey {
		out = append(out, m.start(now, id, p, rekey)...)
	}
	if action.Keepalive && m.allowed(id, true, nil) {
		packet, err := p.epochs.Seal(now, nil, m.mtu)
		if err == nil {
			out = append(out, wireOutput(id, packet)...)
		}
	}
	if a := p.attempt; a != nil {
		if retry := a.Retry(now); retry != nil && m.limits.ChargeRetransmit(now, id, a.Header.Mode) {
			out = append(out, wireOutput(id, retry)...)
		}
	}
	return out
}

func (m *Manager) advanceAll(now time.Time) []emission {
	var out []emission
	m.limits.Expire(now)
	for mode := range m.limits.partitions {
		for id := range m.limits.partitions[mode].peers {
			if !m.allowed(id, true, nil) && !m.allowed(id, false, nil) {
				delete(m.limits.partitions[mode].peers, id)
				m.limits.CancelQueued(id)
			}
		}
	}
	for id, p := range m.peers {
		out = append(out, m.advance(now, id, p, -1, false)...)
		if p.attempt == nil && p.epochs.Current == nil && p.epochs.old.epoch == nil && len(p.acks) == 0 && p.pending == nil && !m.demand(now, p) {
			m.remove(id, p)
		}
	}
	return out
}

func (m *Manager) Write(id types.NodeID, plain []byte) bool {
	m.mu.Lock()
	if m.closed || len(plain) == 0 || len(plain) > m.mtu || !m.allowed(id, true, plain) || !m.allowed(id, true, nil) || !m.identity.Suite().ValidID(id) {
		m.mu.Unlock()
		return false
	}
	p := m.peer(id)
	if p == nil {
		m.mu.Unlock()
		return false
	}
	now := m.now()
	p.demand = now
	out := m.advance(now, id, p, len(plain), true)
	if m.peers[id] != p || !m.allowed(id, true, nil) || !m.allowed(id, true, plain) {
		m.mu.Unlock()
		m.output(out)
		return false
	}
	if packet, err := p.epochs.Seal(now, plain, m.mtu); err == nil {
		p.tx += uint64(len(plain))
		out = append(out, emission{id: id, packet: packet, plain: bytes.Clone(plain)})
		m.mu.Unlock()
		m.output(out)
		return true
	}
	accepted := m.hold(p, plain)
	m.mu.Unlock()
	m.output(out)
	return accepted
}

func (m *Manager) parentMatches(p *managerPeer, h Header) bool {
	if h.Mode == setup {
		return true
	}
	if p == nil {
		return false
	}
	parent := p.epochs.Parent()
	if parent == nil || parent.ID != h.Parent {
		return false
	}
	e := p.epochs.Current
	now := m.now()
	life := e.Lifetime
	return now.Sub(life.lastActivity) < idleSendTimeout && now.Sub(life.installed) < hardAge &&
		(life.silenceAt.IsZero() || now.Before(life.silenceAt)) &&
		e.send.next < hardPackets && e.send.plaintextBytes < hardBytes
}

func (m *Manager) freshRekey(now time.Time, p *managerPeer, h Header) {
	if h.Mode == rekey && m.parentMatches(p, h) {
		p.epochs.Current.Lifetime.Received(now, false)
	}
}

func (m *Manager) Receive(id types.NodeID, packet []byte) {
	m.mu.Lock()
	if m.closed || len(packet) < 2 || packet[0] != version || !m.allowed(id, false, nil) || !m.identity.Suite().ValidID(id) {
		m.mu.Unlock()
		return
	}
	now := m.now()
	p := m.peers[id]
	var out []emission
	if p != nil {
		out = m.advance(now, id, p, -1, false)
		if m.peers[id] != p || !m.allowed(id, false, nil) {
			m.mu.Unlock()
			m.output(out)
			return
		}
	}
	if packet[1] == dataType {
		if p != nil {
			out = append(out, m.receiveData(now, id, p, packet)...)
		}
	} else if f, ok := ParseFlight(m.local, id, m.identity.Suite(), packet); ok {
		out = append(out, m.receiveFlight(now, id, p, f)...)
	}
	m.dispatch()
	m.mu.Unlock()
	m.output(out)
}

func (m *Manager) receiveFlight(now time.Time, id types.NodeID, p *managerPeer, f Flight) []emission {
	h := f.Header
	if p != nil && f.Kind == finishType {
		for _, entry := range p.acks {
			if ack := entry.cache.Response(now, f.Packet); ack != nil {
				if m.limits.ChargeRetransmit(now, id, entry.mode) {
					return wireOutput(id, ack)
				}
				return nil
			}
		}
	}
	var parent *Parent
	if p != nil {
		parent = p.epochs.Parent()
	}
	if !f.Authenticate(parent) {
		return nil
	}
	if f.Kind == probe {
		var budget *PeerCookieBudget
		if p != nil {
			budget = &p.cookies
		}
		if !m.allowed(id, true, nil) {
			return nil
		}
		reply := m.cookies.Answer(now, m.local, id, f.Packet, parent, budget)
		if len(reply) != 0 && h.Mode == rekey && p != nil {
			if p.probeParent != h.Parent {
				p.probeParent = h.Parent
				p.probeCount = 0
			}
			fresh := p.probeCount < len(p.seenProbes)
			for _, seen := range p.seenProbes[:p.probeCount] {
				if seen == h.Attempt {
					fresh = false
					break
				}
			}
			if fresh {
				p.seenProbes[p.probeCount] = h.Attempt
				p.probeCount++
				m.freshRekey(now, p, h)
			}
		}
		return wireOutput(id, reply)
	}
	if p != nil && p.attempt != nil {
		a := p.attempt
		if a.Header == h {
			if retry := a.Duplicate(now, f.Packet); retry != nil {
				if m.limits.ChargeRetransmit(now, id, h.Mode) {
					return wireOutput(id, retry)
				}
				return nil
			}
		}
	}
	if f.Kind == initType {
		return m.queueInit(now, id, p, f)
	}
	if p == nil || p.attempt == nil || p.attempt.Header != h || !p.attempt.Expected(f.Kind) {
		return nil
	}
	a := p.attempt
	switch f.Kind {
	case cookie:
		m.queueCookie(now, id, p, a, f)
	case replyType:
		m.queueReply(now, id, p, a, f)
	case finishType:
		if a.Secrets == nil || a.Candidate == nil || !hmac.Equal(a.Secrets.Confirmation(h, finishType), f.Body) {
			return nil
		}
		m.freshRekey(now, p, h)
		ack, err := MarshalFlight(h, a.Secrets.Confirmation(h, ackType), parent)
		if err != nil {
			return nil
		}
		// At most two Cookie validity windows can contribute accepted
		// attempts during the 10-second Ack cache lifetime.
		if len(p.acks) >= 2*peerSpent {
			return nil
		}
		cache := NewAckCache(now, f.Packet, ack)
		if !m.promote(now, id, p, a) {
			return nil
		}
		p.acks = append(p.acks, cachedAck{cache: cache, mode: h.Mode})
		out := wireOutput(id, ack)
		return append(out, m.flush(now, id, p)...)
	case ackType:
		if a.Secrets == nil || a.Candidate == nil || !hmac.Equal(a.Secrets.Confirmation(h, ackType), f.Body) {
			return nil
		}
		m.freshRekey(now, p, h)
		if m.promote(now, id, p, a) {
			return m.flush(now, id, p)
		}
	}
	return nil
}

func (m *Manager) queueCookie(now time.Time, id types.NodeID, p *managerPeer, a *Attempt, f Flight) {
	h := f.Header
	if _, busy := m.limits.jobs[id]; busy || !m.allowed(id, true, nil) {
		return
	}
	// The first Cookie proves a responding peer; only now does the local
	// attempt take a slot. Without one it keeps retrying its Probe.
	reserved := false
	if !m.limits.HoldsCandidate(id) {
		if !m.limits.ReserveCandidate(id, h.Mode, true) {
			return
		}
		reserved = true
	}
	if !m.limits.ChargeWork(now, id, h.Mode, 3) {
		if reserved {
			m.limits.ReleaseCandidate(id)
		}
		return
	}
	cookieBody := bytes.Clone(f.Body[headerSize:])
	packet := bytes.Clone(f.Packet)
	m.limits.Queue(id, h.Mode, func() {
		if !m.checkWorker(id, p, a, h) {
			return
		}
		init, e, err := MakeInit(h, m.identity, cookieBody)
		m.mu.Lock()
		now := m.now()
		var out []emission
		if err == nil && m.liveAttempt(now, id, p, a, h) && a.Expected(cookie) {
			wire, wireErr := MarshalFlight(h, init, p.epochs.Parent())
			if wireErr == nil {
				a.Init, a.Ephemeral = init, e
				e = nil
				a.RecordFlight(now, packet, wire, replyType)
				m.freshRekey(now, p, h)
				out = wireOutput(id, wire)
			}
		}
		if e != nil {
			e.Discard()
		}
		m.completeWorker(id)
		m.mu.Unlock()
		m.output(out)
	})
}

func (m *Manager) liveAttempt(now time.Time, id types.NodeID, p *managerPeer, a *Attempt, h Header) bool {
	return !m.closed && m.peers[id] == p && p.attempt == a && !a.Expired(now) &&
		m.parentMatches(p, h) && m.allowed(id, false, nil) && m.allowed(id, true, nil)
}

// checkWorker stops expensive work whose queued attempt has expired or lost admission.
func (m *Manager) checkWorker(id types.NodeID, p *managerPeer, a *Attempt, h Header) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.liveAttempt(m.now(), id, p, a, h) {
		return true
	}
	m.completeWorker(id)
	return false
}

func (m *Manager) queueReply(now time.Time, id types.NodeID, p *managerPeer, a *Attempt, f Flight) {
	h := f.Header
	if _, busy := m.limits.jobs[id]; busy {
		return
	}
	if a.Ephemeral == nil || !m.limits.ChargeWork(now, id, h.Mode, 2) {
		return
	}
	e := *a.Ephemeral
	init := bytes.Clone(a.Init)
	reply := bytes.Clone(f.Body)
	packet := bytes.Clone(f.Packet)
	m.limits.Queue(id, h.Mode, func() {
		defer e.Discard()
		if !m.checkWorker(id, p, a, h) {
			return
		}
		secrets, err := AcceptReply(h, m.identity.Suite(), init, reply, &e)
		m.mu.Lock()
		var out []emission
		now := m.now()
		if err == nil && m.liveAttempt(now, id, p, a, h) && a.Expected(replyType) && !p.epochs.Contains(secrets.Epoch) {
			if ep, epErr := NewEpoch(h, secrets, m.local); epErr == nil {
				wire, wireErr := MarshalFlight(h, secrets.Confirmation(h, finishType), p.epochs.Parent())
				if wireErr == nil {
					a.Ephemeral.Discard()
					a.Ephemeral = nil
					a.Secrets, a.Candidate = secrets, ep
					secrets = nil
					a.RecordFlight(now, packet, wire, ackType)
					m.freshRekey(now, p, h)
					out = wireOutput(id, wire)
				} else {
					ep.Discard()
				}
			}
		}
		if secrets != nil {
			*secrets = Secrets{}
		}
		m.completeWorker(id)
		m.mu.Unlock()
		m.output(out)
	})
}

func (m *Manager) acceptsCompeting(p *managerPeer, h Header) bool {
	if p == nil || p.attempt == nil {
		return true
	}
	old := p.attempt.Header
	if old.Mode != h.Mode {
		return h.Mode == setup
	}
	if old.Initiator == h.Initiator {
		return false
	}
	return bytes.Compare(h.Initiator[:], old.Initiator[:]) < 0
}

// candidateCapacity checks the inbound half of the partition; a local attempt
// that the Init would replace holds its slot in the other half.
func (m *Manager) candidateCapacity(id types.NodeID, p *managerPeer, mode byte) bool {
	if p == nil && len(m.peers) >= managerPeerLimit {
		return false
	}
	return m.limits.CandidateRoom(id, mode, false)
}

func (m *Manager) queueInit(now time.Time, id types.NodeID, p *managerPeer, f Flight) []emission {
	h := f.Header
	if _, busy := m.limits.jobs[id]; busy {
		return nil
	}
	slot, ok := m.cookies.InitCookieSlot(now, f.Body)
	if !ok || m.limits.Spent(now, h) || !m.acceptsCompeting(p, h) || !m.limits.ChargeWork(now, id, h.Mode, 1) {
		return nil
	}
	body := bytes.Clone(f.Body)
	packet := bytes.Clone(f.Packet)
	started := now
	m.limits.Queue(id, h.Mode, func() {
		m.mu.Lock()
		if m.closed || !m.allowed(id, false, nil) || !m.allowed(id, true, nil) || !m.parentMatches(m.peers[id], h) || m.now().Sub(started) >= attemptTimeout {
			m.completeWorker(id)
			m.mu.Unlock()
			return
		}
		m.mu.Unlock()
		valid := VerifyInit(h, m.identity.Suite(), body)
		m.mu.Lock()
		now := m.now()
		p := m.peers[id]
		var a *Attempt
		if valid && !m.closed && now.Sub(started) < attemptTimeout && m.allowed(id, false, nil) && m.allowed(id, true, nil) &&
			m.parentMatches(p, h) && m.acceptsCompeting(p, h) && m.candidateCapacity(id, p, h.Mode) && !m.limits.Spent(now, h) &&
			m.limits.ChargeWork(now, id, h.Mode, 3) && m.limits.ReserveSpent(now, id, h, slot) {
			p = m.peer(id)
			if p != nil {
				// Running job stays reserved when canceling the previous attempt.
				m.endAttempt(id, p)
				if m.limits.ReserveCandidate(id, h.Mode, false) {
					a = NewAttempt(started, h, m.local)
					p.attempt = a
				}
			}
		}
		if a == nil {
			m.completeWorker(id)
			m.mu.Unlock()
			return
		}
		m.mu.Unlock()
		reply, secrets, err := makeVerifiedReply(h, m.identity, body)
		m.mu.Lock()
		now = m.now()
		var out []emission
		if err == nil && m.liveAttempt(now, id, p, a, h) && !p.epochs.Contains(secrets.Epoch) {
			ep, epErr := NewEpoch(h, secrets, m.local)
			if epErr == nil {
				wire, wireErr := MarshalFlight(h, reply, p.epochs.Parent())
				if wireErr == nil {
					a.Secrets, a.Candidate = secrets, ep
					secrets = nil
					a.RecordFlight(now, packet, wire, finishType)
					m.freshRekey(now, p, h)
					out = wireOutput(id, wire)
				} else {
					ep.Discard()
				}
			}
		}
		if secrets != nil {
			*secrets = Secrets{}
		}
		if len(out) == 0 && p.attempt == a {
			m.endAttempt(id, p)
			if h.Mode == rekey && p.epochs.Current != nil {
				p.epochs.Current.Lifetime.RekeyFailed(now)
			}
		}
		m.completeWorker(id)
		m.mu.Unlock()
		m.output(out)
	})
	return nil
}

func (m *Manager) promote(now time.Time, id types.NodeID, p *managerPeer, a *Attempt) bool {
	if !m.liveAttempt(now, id, p, a, a.Header) || !p.epochs.Promote(now, a.Header.Mode, a.Candidate) {
		return false
	}
	a.Candidate = nil
	m.endAttempt(id, p)
	p.setupFailures, p.setupRetry = 0, time.Time{}
	return true
}

func (m *Manager) flush(now time.Time, id types.NodeID, p *managerPeer) []emission {
	defer m.clearPending(p)
	var out []emission
	for _, plain := range p.pending {
		if !m.allowed(id, true, plain) {
			continue
		}
		packet, err := p.epochs.Seal(now, plain, m.mtu)
		if err != nil {
			break
		}
		p.tx += uint64(len(plain))
		out = append(out, emission{id: id, packet: packet, plain: bytes.Clone(plain)})
	}
	return out
}

func (m *Manager) receiveData(now time.Time, id types.NodeID, p *managerPeer, packet []byte) []emission {
	if len(packet) < DataOverhead || len(packet)-DataOverhead > m.mtu {
		return nil
	}
	var out []emission
	var plain []byte
	var err error
	a := p.attempt
	if a != nil && a.WaitingForAck() && a.Candidate != nil && a.Candidate.ID == EpochID(packet[2:18]) && m.liveAttempt(now, id, p, a, a.Header) {
		plain, err = a.Candidate.Open(packet, m.mtu)
		if err != nil {
			return nil
		}
		if !m.promote(now, id, p, a) {
			clear(plain)
			return nil
		}
		p.epochs.Current.Lifetime.Received(now, len(plain) != 0 && m.allowed(id, false, plain))
		out = m.flush(now, id, p)
	} else {
		plain, err = p.epochs.openAuthorized(now, packet, m.mtu, func(plain []byte) bool { return m.allowed(id, false, plain) })
		if err != nil {
			return nil
		}
	}
	if len(plain) == 0 || !m.allowed(id, false, plain) {
		clear(plain)
		return out
	}
	p.rx += uint64(len(plain))
	return append(out, emission{id: id, packet: plain, deliver: true})
}

func (m *Manager) Snapshot() []SessionSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []SessionSnapshot
	for id, p := range m.peers {
		if p.epochs.Current != nil && p.epochs.Current.Lifetime != nil {
			out = append(out, SessionSnapshot{Peer: id, Since: p.epochs.Current.Lifetime.installed, RX: p.rx, TX: p.tx})
		}
	}
	return out
}

func (m *Manager) Close() {
	m.mu.Lock()
	if !m.closed {
		m.closed = true
		close(m.stop)
		for id, p := range m.peers {
			m.remove(id, p)
		}
	}
	m.mu.Unlock()
	<-m.done
	m.workers.Wait()
	m.outputs.Wait()
	m.mu.Lock()
	if m.cookies.secret != nil {
		clear(m.cookies.secret[:])
		m.cookies.secret = nil
	}
	m.mu.Unlock()
}
