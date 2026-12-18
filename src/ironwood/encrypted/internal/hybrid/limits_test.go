package hybrid

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
)

func limitID(n int) types.NodeID {
	var id types.NodeID
	binary.BigEndian.PutUint64(id[:8], uint64(n+1))
	return id
}

func TestWorkLimitsPartitioned(t *testing.T) {
	now := time.Unix(1000, 0)
	l := NewLimits()
	if !l.ChargeWork(now, limitID(0), setup, 24) || l.ChargeWork(now, limitID(0), setup, 1) || l.ChargeWork(now, limitID(0), rekey, 1) {
		t.Fatal("per-ID work limit")
	}
	for i := 1; i <= 4; i++ {
		if !l.ChargeWork(now, limitID(i), setup, 24) {
			t.Fatal("setup work denied")
		}
	}
	if !l.ChargeWork(now, limitID(5), setup, 8) || l.ChargeWork(now, limitID(6), setup, 1) {
		t.Fatal("setup global limit")
	}
	if !l.ChargeWork(now, limitID(6), rekey, 24) {
		t.Fatal("setup exhausted rekey work")
	}
	now = now.Add(time.Second)
	if !l.ChargeWork(now, limitID(0), setup, 24) {
		t.Fatal("work budget did not refill")
	}
	for i := 0; i < 8; i++ {
		if !l.ChargeRetransmit(now, limitID(0), setup) {
			t.Fatal("retransmit budget denied")
		}
	}
	if l.ChargeRetransmit(now, limitID(0), rekey) {
		t.Fatal("per-ID retransmit cap across modes")
	}
	for i := 1; i < 8; i++ {
		for j := 0; j < 8; j++ {
			if !l.ChargeRetransmit(now, limitID(i), setup) {
				t.Fatal("retransmit denied")
			}
		}
	}
	if l.ChargeRetransmit(now, limitID(8), setup) || !l.ChargeRetransmit(now, limitID(8), rekey) {
		t.Fatal("retransmit partition")
	}
}

func TestLimiterCapacity(t *testing.T) {
	now := time.Unix(1000, 0)
	l := NewLimits()
	for i := 0; i < partitionLimiters; i++ {
		if l.limiter(now, limitID(i), setup) == nil {
			t.Fatal("setup limiter denied")
		}
	}
	if l.limiter(now, limitID(600), setup) != nil {
		t.Fatal("setup limiter overflow")
	}
	if l.limiter(now, limitID(600), rekey) == nil {
		t.Fatal("rekey limiter obstructed")
	}
	l.Expire(now.Add(19 * time.Second))
	if len(l.partitions[setup].peers) != partitionLimiters {
		t.Fatal("early expiry")
	}
	l.Expire(now.Add(20 * time.Second))
	if len(l.partitions[setup].peers) != 0 || len(l.partitions[rekey].peers) != 0 {
		t.Fatal("idle limiter retained")
	}
}

func TestCandidateAndQueueLimits(t *testing.T) {
	l := NewLimits()
	job := func() {}
	for i := 0; i < 32; i++ {
		id := limitID(i)
		if !l.ReserveCandidate(id, setup, i%2 == 0) || !l.Queue(id, setup, job) {
			t.Fatal("setup limit early")
		}
	}
	if l.ReserveCandidate(limitID(32), setup, true) || l.ReserveCandidate(limitID(32), setup, false) || l.Queue(limitID(32), setup, job) {
		t.Fatal("setup limit exceeded")
	}
	if !l.ReserveCandidate(limitID(32), rekey, true) || !l.Queue(limitID(32), rekey, job) {
		t.Fatal("rekey partition blocked")
	}
	if l.ReserveCandidate(limitID(0), rekey, false) || l.Queue(limitID(0), rekey, job) {
		t.Fatal("duplicate ID across partitions")
	}
	for i := 0; i < 2; i++ {
		id, _, ok := l.Next(setup)
		if !ok || id != limitID(i) {
			t.Fatal("queue ordering")
		}
	}
	if _, _, ok := l.Next(setup); ok {
		t.Fatal("worker cap")
	}
	if _, _, ok := l.Next(rekey); !ok {
		t.Fatal("rekey worker blocked")
	}
	l.CancelQueued(limitID(0))
	if l.Queue(limitID(0), setup, job) {
		t.Fatal("cancel released running job")
	}
	l.Complete(limitID(0))
	if id, _, ok := l.Next(setup); !ok || id != limitID(2) {
		t.Fatal("worker did not become available")
	}
	l.ReleaseCandidate(limitID(0))
	if l.ReserveCandidate(limitID(100), setup, false) || !l.ReserveCandidate(limitID(100), setup, true) {
		t.Fatal("candidate slot not released to its own origin")
	}
}

// Regression for R-12: local attempts and inbound Inits have separate halves.
func TestCandidateOriginsDoNotStarveEachOther(t *testing.T) {
	l := NewLimits()
	for i := 0; i < originCandidates; i++ {
		if !l.ReserveCandidate(limitID(i), setup, true) {
			t.Fatal("local limit early")
		}
	}
	if l.ReserveCandidate(limitID(originCandidates), setup, true) || l.CandidateRoom(limitID(originCandidates), setup, true) {
		t.Fatal("local limit exceeded")
	}
	// A full local half leaves the inbound half intact, and the reverse.
	for i := 0; i < originCandidates; i++ {
		id := limitID(100 + i)
		if !l.CandidateRoom(id, setup, false) || !l.ReserveCandidate(id, setup, false) {
			t.Fatal("inbound starved by local attempts")
		}
	}
	if l.ReserveCandidate(limitID(200), setup, false) {
		t.Fatal("inbound limit exceeded")
	}
	// An inbound Init replacing its own inbound candidate fits; one
	// replacing a local attempt needs a free inbound slot.
	if !l.CandidateRoom(limitID(100), setup, false) || l.CandidateRoom(limitID(0), setup, false) {
		t.Fatal("replacement room")
	}
	if !l.HoldsCandidate(limitID(0)) || l.HoldsCandidate(limitID(200)) {
		t.Fatal("holds")
	}
	l.ReleaseCandidate(limitID(0))
	if l.ReserveCandidate(limitID(0), setup, false) || !l.ReserveCandidate(limitID(0), setup, true) {
		t.Fatal("release crossed origins")
	}
}

func TestSpentLimitsAndExpiry(t *testing.T) {
	now := time.Unix(1000, 0)
	l := NewLimits()
	h := Header{Initiator: limitID(0), Responder: limitID(1), Attempt: EpochID{1}}
	if !l.ReserveSpent(now, h.Initiator, h, 99) || !l.Spent(now, h) || l.ReserveSpent(now, h.Initiator, h, 100) {
		t.Fatal("spent replay")
	}
	if !l.Spent(now.Add(9999*time.Millisecond), h) || l.Spent(now.Add(10*time.Second), h) {
		t.Fatal("previous bucket expiry")
	}
	for i := 2; i <= 8; i++ {
		h.Attempt = EpochID{byte(i)}
		if !l.ReserveSpent(now, h.Initiator, h, 100) {
			t.Fatal("spent cap early")
		}
	}
	h.Attempt = EpochID{9}
	if l.ReserveSpent(now, h.Initiator, h, 100) {
		t.Fatal("peer spent overflow")
	}
	if !l.ReserveSpent(now.Add(10*time.Second), h.Initiator, h, 101) {
		t.Fatal("expired entry blocked new reservation")
	}
	l.Expire(now.Add(20 * time.Second))
	if len(l.spent) != 1 {
		t.Fatalf("expected one retained entry, got %d", len(l.spent))
	}
}

func TestSpentPartitionCapacity(t *testing.T) {
	now := time.Unix(1000, 0)
	l := NewLimits()
	for i := range partitionSpent {
		h := Header{Initiator: limitID(i), Responder: limitID(1000), Attempt: EpochID{1}}
		if !l.ReserveSpent(now, h.Initiator, h, 100) {
			t.Fatal("setup spent capacity blocked early")
		}
	}
	h := Header{Initiator: limitID(partitionSpent), Responder: limitID(1000), Attempt: EpochID{1}}
	if l.ReserveSpent(now, h.Initiator, h, 100) {
		t.Fatal("setup spent capacity exceeded")
	}
	h.Mode = rekey
	h.Parent = EpochID{2}
	if !l.ReserveSpent(now, h.Initiator, h, 100) {
		t.Fatal("setup consumed rekey spent capacity")
	}
	l.Expire(now.Add(20 * time.Second))
	if len(l.spent) != 0 || len(l.spentByPeer) != 0 {
		t.Fatal("expired entries retained")
	}
}
