package hybrid

import (
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
)

const (
	partitionCandidates = 32
	// Each partition splits its candidates evenly between locally initiated
	// attempts and inbound Inits so that neither side can starve the other.
	originCandidates  = partitionCandidates / 2
	partitionSpent    = 256
	partitionLimiters = 512
	partitionQueued   = 32
	partitionWorkers  = 2
	peerSpent         = 8
)

// Limits belongs to the serialized session manager. Callers check admission and
// validate mode 1 outer tags before passing work to it. It never starts jobs.
type Limits struct {
	partitions  [2]limitPartition
	candidates  map[types.NodeID]candidateSlot
	spent       map[Header]spentEntry
	spentByPeer map[types.NodeID]int
	jobs        map[types.NodeID]byte
}

type limitPartition struct {
	work, retransmit bucket
	peers            map[types.NodeID]*peerLimiter
	candidates       [2]int // indexed by origin: inbound, local
	spent, workers   int
	queue            []queuedJob
}

// candidateSlot records the partition and origin a reservation was taken from.
type candidateSlot struct {
	mode  byte
	local bool
}

func origin(local bool) int {
	if local {
		return 1
	}
	return 0
}

type peerLimiter struct {
	work, retransmit bucket
	last             time.Time
}

type spentEntry struct {
	peer   types.NodeID
	expiry time.Time
}

type queuedJob struct {
	id  types.NodeID
	run func()
}

func NewLimits() *Limits {
	l := &Limits{
		candidates:  make(map[types.NodeID]candidateSlot),
		spent:       make(map[Header]spentEntry),
		spentByPeer: make(map[types.NodeID]int),
		jobs:        make(map[types.NodeID]byte),
	}
	for i := range l.partitions {
		l.partitions[i].peers = make(map[types.NodeID]*peerLimiter)
	}
	return l
}

func (l *Limits) limiter(now time.Time, id types.NodeID, mode byte) *peerLimiter {
	p := &l.partitions[mode]
	entry := p.peers[id]
	if entry != nil {
		entry.last = now
		return entry
	}
	if len(p.peers) >= partitionLimiters {
		l.Expire(now)
		if len(p.peers) >= partitionLimiters {
			return nil
		}
	}
	// One per-ID rate applies across both global partitions.
	entry = l.partitions[1-mode].peers[id]
	if entry == nil {
		entry = &peerLimiter{}
	}
	entry.last = now
	p.peers[id] = entry
	return entry
}

func charge(now time.Time, global, peer *bucket, globalRate, peerRate, cost int64) bool {
	global.refill(now, globalRate)
	peer.refill(now, peerRate)
	tokens := cost * int64(time.Second)
	if global.credit < tokens || peer.credit < tokens {
		return false
	}
	global.credit -= tokens
	peer.credit -= tokens
	return true
}

// ChargeWork reserves one token for each expensive operation.
func (l *Limits) ChargeWork(now time.Time, id types.NodeID, mode byte, operations int) bool {
	if mode > rekey || operations < 1 || operations > 24 {
		return false
	}
	entry := l.limiter(now, id, mode)
	if entry == nil {
		return false
	}
	return charge(now, &l.partitions[mode].work, &entry.work, 128, 24, int64(operations))
}

// ChargeRetransmit reserves output capacity for an exact cached retransmit.
func (l *Limits) ChargeRetransmit(now time.Time, id types.NodeID, mode byte) bool {
	if mode > rekey {
		return false
	}
	entry := l.limiter(now, id, mode)
	if entry == nil {
		return false
	}
	return charge(now, &l.partitions[mode].retransmit, &entry.retransmit, 64, 8, 1)
}

// ReserveCandidate reserves a slot for a new attempt from the local or inbound
// half of the mode's partition. An existing reservation for this ID must be
// released explicitly before accepting another attempt.
func (l *Limits) ReserveCandidate(id types.NodeID, mode byte, local bool) bool {
	if mode > rekey {
		return false
	}
	if _, exists := l.candidates[id]; exists {
		return false
	}
	p := &l.partitions[mode]
	if p.candidates[origin(local)] >= originCandidates {
		return false
	}
	p.candidates[origin(local)]++
	l.candidates[id] = candidateSlot{mode: mode, local: local}
	return true
}

// CandidateRoom reports whether ReserveCandidate would succeed once the ID's
// current reservation, if any, is released.
func (l *Limits) CandidateRoom(id types.NodeID, mode byte, local bool) bool {
	if mode > rekey {
		return false
	}
	count := l.partitions[mode].candidates[origin(local)]
	if slot, exists := l.candidates[id]; exists && slot == (candidateSlot{mode: mode, local: local}) {
		count--
	}
	return count < originCandidates
}

// HoldsCandidate reports whether the ID has a reservation.
func (l *Limits) HoldsCandidate(id types.NodeID) bool {
	_, exists := l.candidates[id]
	return exists
}

func (l *Limits) ReleaseCandidate(id types.NodeID) {
	if slot, exists := l.candidates[id]; exists {
		l.partitions[slot.mode].candidates[origin(slot.local)]--
		delete(l.candidates, id)
	}
}

// ReserveSpent remembers the identity of a signed, cookie-valid Init before
// it can produce a Reply. cookieSlot is the actual verified Cookie bucket.
// Expiry is the end of the second 10-second bucket of validity.
func (l *Limits) ReserveSpent(now time.Time, peer types.NodeID, h Header, cookieSlot uint64) bool {
	if !h.valid() || peer != h.Initiator {
		return false
	}
	slot := uint64(now.Unix() / 10)
	if cookieSlot != slot && cookieSlot != slot-1 {
		return false
	}
	l.Expire(now)
	if _, exists := l.spent[h]; exists {
		return false
	}
	p := &l.partitions[h.Mode]
	if p.spent >= partitionSpent || l.spentByPeer[peer] >= peerSpent {
		return false
	}
	end := time.Unix(int64(cookieSlot+2)*10, 0)
	l.spent[h] = spentEntry{peer: peer, expiry: now.Add(end.Sub(now))}
	l.spentByPeer[peer]++
	p.spent++
	return true
}

func (l *Limits) Spent(now time.Time, h Header) bool {
	entry, exists := l.spent[h]
	return exists && now.Before(entry.expiry)
}

// Queue admits at most one outstanding job per ID, including running jobs.
// The session manager owns authorization, input size and result publication.
func (l *Limits) Queue(id types.NodeID, mode byte, job func()) bool {
	if mode > rekey || job == nil {
		return false
	}
	if _, exists := l.jobs[id]; exists {
		return false
	}
	p := &l.partitions[mode]
	if len(p.queue) >= partitionQueued {
		return false
	}
	l.jobs[id] = mode
	p.queue = append(p.queue, queuedJob{id: id, run: job})
	return true
}

// Next returns the next admitted peer in FIFO order (at most one job per ID).
// Complete must be called after the returned job finishes, even on failure.
func (l *Limits) Next(mode byte) (types.NodeID, func(), bool) {
	if mode > rekey {
		return types.NodeID{}, nil, false
	}
	p := &l.partitions[mode]
	if p.workers >= partitionWorkers || len(p.queue) == 0 {
		return types.NodeID{}, nil, false
	}
	job := p.queue[0]
	copy(p.queue, p.queue[1:])
	p.queue[len(p.queue)-1] = queuedJob{}
	p.queue = p.queue[:len(p.queue)-1]
	p.workers++
	return job.id, job.run, true
}

func (l *Limits) Complete(id types.NodeID) {
	mode, ok := l.jobs[id]
	if !ok {
		return
	}
	p := &l.partitions[mode]
	for _, job := range p.queue {
		if job.id == id {
			return
		}
	}
	p.workers--
	delete(l.jobs, id)
}

// CancelQueued removes pending work without releasing an executing job's slot.
func (l *Limits) CancelQueued(id types.NodeID) {
	mode, ok := l.jobs[id]
	if !ok {
		return
	}
	p := &l.partitions[mode]
	for i, job := range p.queue {
		if job.id != id {
			continue
		}
		copy(p.queue[i:], p.queue[i+1:])
		p.queue[len(p.queue)-1] = queuedJob{}
		p.queue = p.queue[:len(p.queue)-1]
		delete(l.jobs, id)
		return
	}
}

// wait returns how long the manager's loop may sleep as far as the limits are
// concerned: one tick while a job is queued or running, managerSleep while
// entries wait for Expire, managerIdle when there is nothing.
func (l *Limits) wait() time.Duration {
	if len(l.jobs) != 0 {
		return managerTick
	}
	if len(l.spent) != 0 || len(l.partitions[setup].peers) != 0 || len(l.partitions[rekey].peers) != 0 {
		return managerSleep
	}
	return managerIdle
}

// Expire releases exhausted replay retention and idle limiter entries. It
// never evicts unexpired entries to create space.
func (l *Limits) Expire(now time.Time) {
	for h, e := range l.spent {
		if now.Before(e.expiry) {
			continue
		}
		delete(l.spent, h)
		l.partitions[h.Mode].spent--
		l.spentByPeer[e.peer]--
		if l.spentByPeer[e.peer] == 0 {
			delete(l.spentByPeer, e.peer)
		}
	}
	for i := range l.partitions {
		p := &l.partitions[i]
		for id, entry := range p.peers {
			if now.Sub(entry.last) >= 20*time.Second {
				delete(p.peers, id)
			}
		}
	}
}
