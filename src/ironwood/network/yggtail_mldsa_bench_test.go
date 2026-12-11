package network

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"net"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Arceliar/phony"
	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
)

type routingBenchIdentity struct {
	identity types.NodeIdentity
	id       types.NodeID
}

func benchRoutingIdentities(tb testing.TB, count int, pq bool) []routingBenchIdentity {
	tb.Helper()
	identities := make([]routingBenchIdentity, count)
	for i := range identities {
		seed := sha256.Sum256(binary.BigEndian.AppendUint64(nil, uint64(i)))
		var identity types.NodeIdentity
		var err error
		if pq {
			identity, err = keys.NewMLDSA65Identity(seed[:])
		} else {
			identity, err = types.NewEd25519Identity(ed25519.NewKeyFromSeed(seed[:]))
		}
		if err != nil {
			tb.Fatal(err)
		}
		id, ok := identity.Suite().ID(identity.PublicBytes())
		if !ok {
			tb.Fatal("identity rejected")
		}
		identities[i] = routingBenchIdentity{identity: identity, id: id}
	}
	// A deterministic ID ordering permits identical parent selection
	// opportunities in both suites despite different ID derivations.
	slices.SortFunc(identities, func(a, b routingBenchIdentity) int {
		return bytes.Compare(a.id[:], b.id[:])
	})
	return identities
}

type routingBenchConn struct {
	net.Conn
	sent    *atomic.Uint64
	stats   *routingBenchStats
	pending []byte
}

type routingBenchStats struct{ counts, sizes [10]atomic.Uint64 }

func (c *routingBenchConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.sent.Add(uint64(n))
	if c.stats != nil {
		c.pending = append(c.pending, p[:n]...)
		for len(c.pending) > 0 {
			size, h := binary.Uvarint(c.pending)
			if h <= 0 || int(size) > len(c.pending)-h {
				break
			}
			k := c.pending[h]
			frame := h + int(size)
			c.stats.counts[k].Add(1)
			c.stats.sizes[k].Add(uint64(frame))
			c.pending = c.pending[frame:]
		}
	}
	return n, err
}

func connectRoutingBench(a, b *PacketConn, total *atomic.Uint64) {
	connectMeasured(a, b, total, nil)
}
func connectMeasured(a, b *PacketConn, total *atomic.Uint64, stats *routingBenchStats) {
	left, right := net.Pipe()
	go func() {
		_ = a.HandleConn(ed25519.PublicKey(b.LocalAddr().(types.Addr)), &routingBenchConn{Conn: left, sent: total, stats: stats}, 0)
	}()
	go func() {
		_ = b.HandleConn(ed25519.PublicKey(a.LocalAddr().(types.Addr)), &routingBenchConn{Conn: right, sent: total, stats: stats}, 0)
	}()
}

func waitRoutingBenchRoot(tb testing.TB, nodes []*PacketConn, root types.NodeID, timeout time.Duration) {
	tb.Helper()
	start := time.Now()
	for {
		ready := true
		for _, node := range nodes {
			phony.Block(&node.core.router, func() {
				got, _, valid := node.core.router._getRootAndDists(node.core.crypto.publicKey)
				ready = ready && valid && got == publicKey(root)
			})
			if !ready {
				break
			}
		}
		if ready {
			return
		}
		if time.Since(start) > timeout {
			tb.Fatal("routing tree did not converge")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func benchAnnouncementSize(tb testing.TB, identity types.NodeIdentity) int {
	tb.Helper()
	var c crypto
	if err := c.initIdentity(nil, identity); err != nil {
		tb.Fatal(err)
	}
	res := routerSigRes{routerSigReq: routerSigReq{seq: 7, nonce: 11}, port: 0}
	msg := res.bytesForSig(c.publicKey, c.publicKey)
	res.psig = c.sign(parentContext, msg)
	ann := routerAnnounce{key: c.publicKey, parent: c.publicKey, routerSigRes: res, sig: c.sign(childContext, msg)}
	if !ann.check(identity.Suite()) {
		tb.Fatal("invalid announcement")
	}
	w := peerWriter{peer: &peer{peers: &peers{core: &core{crypto: c}}}}
	_, pending := w.linkPacket(&ann)
	w.commitKeys(pending)
	encoded, _ := w.linkPacket(&ann)
	wire, err := encoded.encode(nil)
	if err != nil {
		tb.Fatal(err)
	}
	if len(wire) != encoded.size() {
		tb.Fatal("incorrect encoded size")
	}
	return len(wire)
}

// BenchmarkRoutingIdentityComparison measures a fixed 32-node binary tree.
// This exceeds the eight-node upstream in-memory test. Both suites use the
// same placement of relative ID ranks, including the same root position.
// All bytes counted are raw routing-link traffic (including keepalives),
// with no application packets sent before the convergence observation.
func BenchmarkRoutingIdentityComparison(b *testing.B) {
	const count = 32
	for _, tc := range []struct {
		name string
		pq   bool
	}{{"Ed25519", false}, {"ML-DSA-65", true}} {
		b.Run(tc.name, func(b *testing.B) {
			identities := benchRoutingIdentities(b, count, tc.pq)
			annSize := benchAnnouncementSize(b, identities[0].identity)
			members := make(map[types.NodeID]bool, count)
			for _, node := range identities {
				members[node.id] = true
			}
			member := func(id types.NodeID) bool { return members[id] }
			var totalTime time.Duration
			var totalBytes uint64
			const refresh = 12 * time.Second
			names := []string{"sigreq", "sigres", "announce", "bloom", "path"}
			metrics := make(map[string]uint64)
			for range b.N {
				func() {
					nodes := make([]*PacketConn, count)
					for i := range nodes {
						// Both suites use the same rank permutation and put
						// the root away from the middle of the tree.
						rank := (i*11 + 7) % count
						pc, err := NewPacketConn(nil, WithIdentity(identities[rank].identity), WithRouterRefresh(refresh), WithRoutingMembership(member, 256))
						if err != nil {
							b.Fatal(err)
						}
						defer pc.Close()
						nodes[i] = pc
					}
					var sent atomic.Uint64
					var stats routingBenchStats
					start := time.Now()
					for i := 1; i < len(nodes); i++ {
						connectMeasured(nodes[(i-1)/2], nodes[i], &sent, &stats)
					}
					waitRoutingBenchRoot(b, nodes, identities[0].id, time.Minute)
					totalTime += time.Since(start)
					totalBytes += sent.Load()
					snapshot := func(phase string, before *[10][2]uint64) {
						for k := wireProtoSigReq; k <= wireProtoPathBroken; k++ {
							name := names[min(int(k-wireProtoSigReq), 4)]
							count, size := stats.counts[k].Load(), stats.sizes[k].Load()
							metrics[phase+name+"-frames"] += count - before[k][0]
							metrics[phase+name+"-B"] += size - before[k][1]
							before[k] = [2]uint64{count, size}
						}
					}
					var before [10][2]uint64
					snapshot("convergence-", &before)
					time.Sleep(refresh)
					// Let outstanding announcements drain before measuring refresh.
					for k := range before {
						before[k] = [2]uint64{stats.counts[k].Load(), stats.sizes[k].Load()}
					}
					idleStart := sent.Load()
					time.Sleep(refresh)
					metrics["refresh-B"] += sent.Load() - idleStart
					snapshot("refresh-", &before)
				}()
			}
			for name, value := range metrics {
				b.ReportMetric(float64(value)/float64(b.N), name)
			}
			b.ReportMetric(float64(annSize), "announcement-B")
			b.ReportMetric(float64(totalBytes)/float64(b.N), "routing-B/op")
			b.ReportMetric(float64(totalTime)/float64(b.N)/float64(time.Millisecond), "convergence-ms/op")
		})
	}
}

// A leaf may be missing the tree root in its manifest while remaining able to
// exchange the manifest gossip with its immediate, admitted neighbor.
func TestMLDSARouteMissingRootMembership(t *testing.T) {
	identities := benchRoutingIdentities(t, 3, true)
	root, neighbor, leaf := identities[0].id, identities[1].id, identities[2].id
	var rootQueries atomic.Uint64
	allMembers := func(id types.NodeID) bool {
		return id == root || id == neighbor || id == leaf
	}
	leafMembers := func(id types.NodeID) bool {
		if id == root {
			rootQueries.Add(1)
		}
		return id == leaf || id == neighbor
	}
	nodes := make([]*PacketConn, len(identities))
	for i, identity := range identities {
		member := allMembers
		if identity.id == leaf {
			member = leafMembers
		}
		pc, err := NewPacketConn(nil, WithIdentity(identity.identity), WithRoutingMembership(member, 1))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pc.Close() })
		nodes[i] = pc
	}
	var sent atomic.Uint64
	connectRoutingBench(nodes[0], nodes[1], &sent)
	connectRoutingBench(nodes[1], nodes[2], &sent)
	waitRoutingBenchRoot(t, nodes, root, 15*time.Second)
	if rootQueries.Load() == 0 {
		t.Fatal("leaf never evaluated tree root against membership policy")
	}
	for _, pair := range [][2]int{{2, 1}, {1, 2}} {
		src, dst := nodes[pair[0]], nodes[pair[1]]
		payload := []byte("manifest gossip")
		deadline := time.Now().Add(10 * time.Second)
		for {
			if _, err := src.WriteTo(payload, dst.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			_ = dst.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
			buf := make([]byte, len(payload))
			n, from, err := dst.ReadFrom(buf)
			if err == nil && bytes.Equal(buf[:n], payload) && from.String() == src.LocalAddr().String() {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("missing-root routing delivery %v failed: %v", pair, err)
			}
		}
	}
}

func TestMLDSAAnnouncementValidation(t *testing.T) {
	identities := benchRoutingIdentities(t, 2, true)
	var c core
	configDefaults()(&c.config)
	if err := c.crypto.initIdentity(nil, identities[1].identity); err != nil {
		t.Fatal(err)
	}
	r := &c.router
	r.core = &c
	r.infos = make(map[publicKey]routerInfo)
	r.timers = make(map[publicKey]*time.Timer)
	r.sent = make(map[publicKey]map[publicKey]struct{})
	r.cache = make(map[publicKey]routerPath)
	remote := publicKey(identities[0].id)
	r.sent[remote] = make(map[publicKey]struct{})
	p := &peer{key: remote, peers: &peers{core: &c}, routingWork: new(routingWork)}
	t.Cleanup(func() {
		phony.Block(r, func() {
			for _, timer := range r.timers {
				timer.Stop()
			}
		})
	})

	var signer crypto
	if err := signer.initIdentity(nil, identities[0].identity); err != nil {
		t.Fatal(err)
	}
	ann := routerAnnounce{
		key: remote, parent: remote,
		routerSigRes: routerSigRes{routerSigReq: routerSigReq{seq: 7, nonce: 11}},
	}
	msg := ann.bytesForSig(remote, remote)
	ann.psig = signer.sign(parentContext, msg)
	ann.sig = signer.sign(childContext, msg)
	writer := peerWriter{peer: p}
	encoded, _ := writer.linkPacket(&ann)
	wire, err := encoded.encode(nil)
	if err != nil {
		t.Fatal(err)
	}
	handle := func(data []byte) error {
		var err error
		phony.Block(p, func() {
			var apply func() error
			apply, err = p.prepareProofFrame(wireProtoAnnounce, data)
			if err == nil {
				err = apply()
			}
		})
		return err
	}
	forged := bytes.Clone(wire)
	forged[len(forged)-1] ^= 1
	if err := handle(forged); err != types.ErrBadMessage {
		t.Fatalf("modified signature validation: %v", err)
	}
	if err := handle(append(bytes.Clone(wire), 0)); err != types.ErrDecode {
		t.Fatalf("trailing bytes validation: %v", err)
	}
	frame := make([]byte, 2+routingMaxSize(c.crypto.identity.Suite(), wireProtoAnnounce))
	frame[0] = byte(wireProtoAnnounce)
	if err := p._handlePacket(frame); err != types.ErrOversizedMessage {
		t.Fatalf("oversized announcement validation: %v", err)
	}
	phony.Block(r, func() {
		if len(r.infos) != 0 {
			t.Error("invalid announcement changed routing state")
		}
	})
	if err := handle(wire); err != nil {
		t.Fatal(err)
	}
	var original *time.Timer
	phony.Block(r, func() {
		info, ok := r.infos[remote]
		if !ok || !info.sameAnnouncement(&ann) {
			t.Error("valid announcement did not reach routing state")
		}
		original = r.timers[remote]
	})
	if err := handle(wire); err != nil {
		t.Fatal(err)
	}
	phony.Block(r, func() {
		if original == nil || r.timers[remote] != original || len(r.infos) != 1 {
			t.Error("exact replay changed the route or extended its lifetime")
		}
	})
}
