package hybrid

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
)

// benchPolicy counts its calls. With members set it does the work of the
// node's session policy per call: an atomic view load, the hex encoding of
// the ID and a lookup in a member map of manifest size.
type benchPolicy struct {
	calls   atomic.Int64
	members atomic.Pointer[map[string]struct{}]
}

func (p *benchPolicy) allow(id types.NodeID, _ bool, _ []byte) bool {
	p.calls.Add(1)
	m := p.members.Load()
	if m == nil {
		return true
	}
	_, ok := (*m)[hex.EncodeToString(id[:])]
	return ok
}

func benchIdentity(b *testing.B, n int) (types.NodeIdentity, types.NodeID) {
	b.Helper()
	seed := make([]byte, 32)
	seed[0], seed[1] = byte(n), byte(n>>8)
	// ML-DSA-65 as deployed: its ValidID is free, unlike the Ed25519
	// point check that upstream identities pay on every packet.
	id, err := keys.NewMLDSA65Identity(seed)
	if err != nil {
		b.Fatal(err)
	}
	nid, _ := id.Suite().ID(id.PublicBytes())
	return id, nid
}

// benchStar connects one sender to peers receivers. Wire packets are handed
// over synchronously in the calling goroutine, so a Write returns after the
// receiver delivered the datagram (or dropped it).
type benchStar struct {
	sender    *Manager
	senderID  types.NodeID
	receivers []*Manager
	ids       []types.NodeID
	delivered atomic.Int64
	policy    *benchPolicy
}

func newBenchStar(b *testing.B, peers int, nodeLike bool) *benchStar {
	b.Helper()
	s := &benchStar{policy: new(benchPolicy)}
	ident, sid := benchIdentity(b, 0)
	s.senderID = sid
	byID := map[types.NodeID]*Manager{}
	var mu sync.RWMutex
	s.sender = NewManager(ident, s.policy.allow, func(to types.NodeID, pkt []byte) {
		mu.RLock()
		r := byID[to]
		mu.RUnlock()
		r.Receive(sid, pkt)
	}, func(types.NodeID, []byte) {})
	members := map[string]struct{}{hex.EncodeToString(sid[:]): {}}
	for i := range peers {
		ident, id := benchIdentity(b, i+1)
		r := NewManager(ident, s.policy.allow, func(_ types.NodeID, pkt []byte) { s.sender.Receive(id, pkt) },
			func(types.NodeID, []byte) { s.delivered.Add(1) })
		mu.Lock()
		byID[id] = r
		mu.Unlock()
		s.receivers = append(s.receivers, r)
		s.ids = append(s.ids, id)
		members[hex.EncodeToString(id[:])] = struct{}{}
	}
	// A manifest-sized member map: 250 nodes (section 5.3 limit).
	for i := len(members); i < 250; i++ {
		members[fmt.Sprintf("%064x", i)] = struct{}{}
	}
	if nodeLike {
		s.policy.members.Store(&members)
	}
	b.Cleanup(func() {
		s.sender.Close()
		for _, r := range s.receivers {
			r.Close()
		}
	})
	// Establish every session before measuring.
	for _, id := range s.ids {
		deadline := time.Now().Add(5 * time.Second)
		before := s.delivered.Load()
		for s.delivered.Load() == before {
			s.sender.Write(id, []byte("warm"))
			if time.Now().After(deadline) {
				b.Fatal("session setup did not complete")
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	return s
}

// BenchmarkManagerDatagram measures one application datagram through an
// established session: Seal under the sender's Manager.mu, Open under the
// receiver's, and every policy call on the way (reported as policy/op).
func BenchmarkManagerDatagram(b *testing.B) {
	for _, size := range []int{64, 1280} {
		for _, nodeLike := range []bool{false, true} {
			name := fmt.Sprintf("size=%d/policy=trivial", size)
			if nodeLike {
				name = fmt.Sprintf("size=%d/policy=nodelike", size)
			}
			b.Run(name, func(b *testing.B) {
				s := newBenchStar(b, 1, nodeLike)
				payload := bytes.Repeat([]byte{0x5a}, size)
				s.policy.calls.Store(0)
				before := s.delivered.Load()
				b.SetBytes(int64(size))
				b.ReportAllocs()
				b.ResetTimer()
				for range b.N {
					if !s.sender.Write(s.ids[0], payload) {
						b.Fatal("write refused")
					}
				}
				b.StopTimer()
				if got := s.delivered.Load() - before; got != int64(b.N) {
					b.Fatalf("delivered %d of %d", got, b.N)
				}
				b.ReportMetric(float64(s.policy.calls.Load())/float64(b.N), "policy/op")
			})
		}
	}
}

// BenchmarkManagerParallelPeers writes to eight different destinations from
// parallel goroutines. All of them share the sender's Manager.mu; compare
// ns/op with -cpu 1 to see how far encryption under that lock scales.
func BenchmarkManagerParallelPeers(b *testing.B) {
	s := newBenchStar(b, 8, true)
	payload := bytes.Repeat([]byte{0x5a}, 1280)
	var next atomic.Int64
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		id := s.ids[int(next.Add(1)-1)%len(s.ids)]
		for pb.Next() {
			s.sender.Write(id, payload)
		}
	})
}

// BenchmarkManagerDuplex measures 1280-byte writes to one peer, alone and while
// another goroutine sends the same number of datagrams from a second peer to
// this manager: the tun reader and the wire reader of a node share Manager.mu.
func BenchmarkManagerDuplex(b *testing.B) {
	for _, duplex := range []bool{false, true} {
		name := "send"
		if duplex {
			name = "duplex"
		}
		b.Run(name, func(b *testing.B) {
			s := newBenchStar(b, 2, false)
			payload := bytes.Repeat([]byte{0x5a}, 1280)
			b.SetBytes(int64(len(payload)))
			b.ReportAllocs()
			b.ResetTimer()
			var wg sync.WaitGroup
			if duplex {
				wg.Go(func() {
					for range b.N {
						s.receivers[1].Write(s.senderID, payload)
					}
				})
			}
			for range b.N {
				s.sender.Write(s.ids[0], payload)
			}
			wg.Wait()
		})
	}
}

// BenchmarkManagerTick measures one 25 ms tick of the session loop (spec
// 6.8): with no sessions it is the cost of the idle wake-up.
func BenchmarkManagerTick(b *testing.B) {
	for _, peers := range []int{0, 8} {
		b.Run(fmt.Sprintf("sessions=%d", peers), func(b *testing.B) {
			s := newBenchStar(b, peers, true)
			m := s.sender
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				m.mu.Lock()
				out := m.tick(m.now())
				m.mu.Unlock()
				m.output(out)
			}
		})
	}
}
