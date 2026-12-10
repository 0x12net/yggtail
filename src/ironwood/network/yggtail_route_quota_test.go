package network

import (
	"testing"
	"time"

	"github.com/Arceliar/phony"
	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
)

func TestRoutingQuotaPerNeighbor(t *testing.T) {
	c := new(core)
	configDefaults()(&c.config)
	c.config.routerTimeout = time.Minute
	c.crypto.publicKey = publicKey{99}
	members := map[types.NodeID]bool{{10}: true, {11}: true}
	WithRoutingMembership(func(id types.NodeID) bool { return members[id] }, 2)(&c.config)
	r := &c.router
	r.core = c
	r.infos = make(map[publicKey]routerInfo)
	r.timers = make(map[publicKey]*time.Timer)
	r.sent = make(map[publicKey]map[publicKey]struct{})
	r.cache = make(map[publicKey]routerPath)
	r.peers = make(map[publicKey]map[*peer]struct{})
	r.quota.init(c.config.routingMember, c.config.nonmemberRouteLimit)
	a, b := publicKey{100}, publicKey{101}
	for _, owner := range []publicKey{a, b} {
		r.peers[owner] = map[*peer]struct{}{new(peer): {}}
		r.sent[owner] = make(map[publicKey]struct{})
	}
	t.Cleanup(func() {
		phony.Block(r, func() {
			for _, timer := range r.timers {
				timer.Stop()
			}
		})
	})

	phony.Block(r, func() {
		update := func(key, owner publicKey, seq uint64, accept bool) {
			t.Helper()
			ann := routerAnnounce{key: key, parent: key, routerSigRes: routerSigRes{routerSigReq: routerSigReq{seq: seq}}}
			updated, rejected := r._updateFrom(&ann, &owner)
			if updated != accept || rejected == accept {
				t.Errorf("key=%v owner=%v seq=%d updated=%v rejected=%v want=%v", key[0], owner[0], seq, updated, rejected, accept)
			}
		}
		// One neighbor cannot use another's allocation.
		update(publicKey{1}, a, 1, true)
		update(publicKey{2}, a, 1, true)
		update(publicKey{3}, a, 1, false)
		update(publicKey{3}, b, 1, true)
		update(publicKey{4}, b, 1, true)
		update(publicKey{5}, b, 1, false)

		// A replacement from the original sender consumes no additional
		// entry; a different sender must have a slot before taking ownership.
		update(publicKey{1}, a, 2, true)
		update(publicKey{1}, b, 3, false)
		if _, ok := r.quota.sources[publicKey{1}][a]; !ok {
			t.Error("rejected update transferred reservation")
		}
		r._removeRouteInfo(publicKey{4})
		update(publicKey{1}, b, 3, true)
		if _, ok := r.quota.sources[publicKey{1}][b]; !ok || len(r.quota.sources[publicKey{1}]) != 1 {
			t.Error("accepted update did not transfer reservation")
		}
		update(publicKey{5}, a, 1, true)

		// Known members do not consume unknown capacity, but changing the
		// manifest reclassifies them against the original sender.
		update(publicKey{10}, a, 1, true)
		update(publicKey{11}, a, 1, true)
		delete(members, types.NodeID{10})
		delete(members, types.NodeID{11})
		r.quota.prune(r)
		if len(r.quota.entries[a]) != 2 || len(r.quota.entries[b]) != 2 {
			t.Error("reclassification violated independent quotas")
		}
		if _, ok := r.infos[publicKey{10}]; ok {
			t.Error("revoked member survived overquota prune")
		}

		// A disconnected neighbor keeps its routes and its used allowance.
		peersOfA := r.peers[a]
		delete(r.peers, a)
		r.quota.prune(r)
		if len(r.quota.entries[a]) != 2 || len(r.quota.entries[b]) != 2 {
			t.Error("disconnect changed the allocations")
		}
		r.peers[a] = peersOfA
		update(publicKey{20}, a, 1, false)
		for key := range r.quota.entries[a] {
			r._removeRouteInfo(key)
		}

		// The normal timer expiration also releases the originating quota.
		r._removeRouteInfo(publicKey{3})
		c.config.routerTimeout = 5 * time.Millisecond
		update(publicKey{6}, b, 1, true)
	})
	deadline := time.Now().Add(time.Second)
	for {
		var exists bool
		phony.Block(r, func() { _, exists = r.infos[publicKey{6}] })
		if !exists {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("route expiration did not fire")
		}
		time.Sleep(time.Millisecond)
	}
	phony.Block(r, func() {
		if _, ok := r.quota.sources[publicKey{6}]; ok || len(r.quota.entries[b]) != 1 {
			t.Error("expired route still consumed quota")
		}
		ann := routerAnnounce{key: publicKey{7}, parent: publicKey{7}, routerSigRes: routerSigRes{routerSigReq: routerSigReq{seq: 1}}}
		if updated, _ := r._updateFrom(&ann, &b); !updated {
			t.Error("expiration slot was not reusable")
		}
		// Equivalent support from two neighbors takes a slot of each, without
		// another route entry.
		r._removeRouteInfo(publicKey{7})
		c.config.routerTimeout = time.Minute
		r.peers[a] = map[*peer]struct{}{new(peer): {}}
		alt := routerAnnounce{key: publicKey{8}, parent: publicKey{8}, routerSigRes: routerSigRes{routerSigReq: routerSigReq{seq: 1}}}
		if updated, _ := r._updateFrom(&alt, &a); !updated {
			t.Error("first alternate route not accepted")
		}
		r.quota.rememberEquivalent(r, alt.key, b)
		if len(r.quota.sources[alt.key]) != 2 || len(r.quota.entries[b]) != 2 {
			t.Error("equivalent source did not consume its own bounded slot")
		}
		// Losing both neighbors leaves the route to the router timeout.
		delete(r.peers, a)
		delete(r.peers, b)
		r.quota.prune(r)
		if _, ok := r.infos[alt.key]; !ok {
			t.Error("route lost with its neighbors")
		}
	})
}

// Neighbors that connect under ever new identities and leave share one limit;
// the route of a connected neighbor to the root survives.
func TestRoutingQuotaDisconnectedTotal(t *testing.T) {
	ids := benchRoutingIdentities(t, 1, true)
	pc := mldsaNode(t, ids[0], WithRoutingMembership(func(types.NodeID) bool { return false }, 4))
	r := &pc.core.router
	phony.Block(r, func() {
		update := func(key, parent, owner publicKey) {
			ann := routerAnnounce{key: key, parent: parent, routerSigRes: routerSigRes{routerSigReq: routerSigReq{seq: 1}}}
			if updated, _ := r._updateFrom(&ann, &owner); !updated {
				t.Error("route refused")
			}
		}
		live, root := publicKey{250}, publicKey{249}
		r.peers[live] = map[*peer]struct{}{new(peer): {}}
		update(root, root, publicKey{251})
		update(live, root, live)
		for owner := range byte(20) {
			for i := range byte(4) {
				update(publicKey{1 + owner, i}, publicKey{1 + owner, i}, publicKey{100 + owner})
			}
		}
		r.quota.prune(r)
		if _, ok := r.infos[root]; !ok || len(r.quota.sources) != 5 {
			t.Errorf("root kept: %v, routes: %d", ok, len(r.quota.sources))
		}
		delete(r.peers, live)
	})
}
