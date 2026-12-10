package network

import (
	"sort"

	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
)

const defaultNonmemberRouteLimit = 256

// WithRoutingMembership bounds the routing entries for unknown identities
// attributable to each authenticated neighbor. The callback is advisory for
// routing, and must be safe to call concurrently with manifest updates.
// A nil callback leaves upstream behavior unchanged; a nonpositive limit
// selects the default. Direct links, payload and session admission are separate.
func WithRoutingMembership(member func(types.NodeID) bool, nonmemberLimit int) Option {
	if nonmemberLimit <= 0 {
		nonmemberLimit = defaultNonmemberRouteLimit
	}
	return func(c *config) {
		c.routingMember = member
		c.nonmemberRouteLimit = nonmemberLimit
	}
}

// routingQuota is confined to the router actor. Store a route's accepted
// source even while its identity is a member, so a newly revoked member can
// be reclassified without letting it consume another neighbor's allowance.
type routingQuota struct {
	member  func(types.NodeID) bool
	limit   int
	sources map[publicKey]map[publicKey]struct{}
	entries map[publicKey]map[publicKey]struct{}
}

func (q *routingQuota) init(member func(types.NodeID) bool, limit int) {
	q.member = member
	q.limit = limit
	if q.member != nil {
		q.sources = make(map[publicKey]map[publicKey]struct{})
		q.entries = make(map[publicKey]map[publicKey]struct{})
	}
}

func (q *routingQuota) canStore(r *router, key, source publicKey) bool {
	if q.member == nil || key == r.core.crypto.publicKey || q.member(types.NodeID(key)) {
		return true
	}
	// An already charged entry may be refreshed without another slot.
	if _, ok := q.entries[source][key]; ok {
		return true
	}
	unknown := 0
	for id := range q.entries[source] {
		if !q.member(types.NodeID(id)) {
			unknown++
			if unknown >= q.limit {
				return false
			}
		}
	}
	return unknown < q.limit
}

func (q *routingQuota) record(key, source publicKey) {
	if q.member == nil {
		return
	}
	// A better announcement invalidates support for the previous content.
	q.remove(key)
	q.addSource(key, source)
}

func (q *routingQuota) addSource(key, source publicKey) {
	if q.entries[source] == nil {
		q.entries[source] = make(map[publicKey]struct{})
	}
	if q.sources[key] == nil {
		q.sources[key] = make(map[publicKey]struct{})
	}
	q.entries[source][key] = struct{}{}
	q.sources[key][source] = struct{}{}
}

func (q *routingQuota) rememberEquivalent(r *router, key, source publicKey) {
	if q.member == nil || key == r.core.crypto.publicKey || !q.canStore(r, key, source) {
		return
	}
	if len(q.sources[key]) == 0 {
		return
	}
	q.addSource(key, source)
}

func (q *routingQuota) removeSource(key, source publicKey) {
	delete(q.entries[source], key)
	if len(q.entries[source]) == 0 {
		delete(q.entries, source)
	}
	delete(q.sources[key], source)
	if len(q.sources[key]) == 0 {
		delete(q.sources, key)
	}
}

func (q *routingQuota) remove(key publicKey) {
	for source := range q.sources[key] {
		q.removeSource(key, source)
	}
}

// prune enforces the limits after membership changes and disconnects. A
// disconnected neighbor keeps its entries until the normal router timeout,
// like upstream: the remaining neighbors do not announce these routes again
// before the next sequence number, so dropping an unknown tree root with the
// link it came over would cut the node off.
func (q *routingQuota) prune(r *router) {
	for owner := range q.entries {
		q.pruneOwner(r, owner)
	}
	q.pruneDisconnected(r)
}

// pruneDisconnected applies one limit to all unknown routes without a connected
// source. A node without a manifest links to any identity it dials, so the
// limit per neighbor does not bound connections under changing identities.
func (q *routingQuota) pruneDisconnected(r *router) {
	var orphans []publicKey
	for key, sources := range q.sources {
		connected := false
		for source := range sources {
			connected = connected || len(r.peers[source]) > 0
		}
		if !connected && !q.member(types.NodeID(key)) {
			orphans = append(orphans, key)
		}
	}
	if len(orphans) <= q.limit {
		return
	}
	// Routes that lead to the root from here or from a neighbor stay longest.
	used := make(map[publicKey]bool)
	for _, key := range r._getAncestry(r.core.crypto.publicKey) {
		used[key] = true
	}
	for peer := range r.peers {
		for _, key := range r._getAncestry(peer) {
			used[key] = true
		}
	}
	sort.Slice(orphans, func(i, j int) bool {
		if used[orphans[i]] != used[orphans[j]] {
			return used[orphans[i]]
		}
		return orphans[i].less(orphans[j])
	})
	for _, key := range orphans[q.limit:] {
		r._removeRouteInfo(key)
	}
}

func (q *routingQuota) pruneOwner(r *router, owner publicKey) {
	var unknown []publicKey
	for key := range q.entries[owner] {
		if !q.member(types.NodeID(key)) {
			unknown = append(unknown, key)
		}
	}
	if len(unknown) <= q.limit {
		return
	}
	// Retain the neighbor's own announcement first, then lowest IDs, so a
	// reclassification does not preferentially remove the direct route.
	sort.Slice(unknown, func(i, j int) bool {
		if unknown[i] == owner {
			return unknown[j] != owner
		}
		if unknown[j] == owner {
			return false
		}
		return unknown[i].less(unknown[j])
	})
	for _, key := range unknown[q.limit:] {
		q.removeSource(key, owner)
		if len(q.sources[key]) == 0 {
			r._removeRouteInfo(key)
		}
	}
}

// _removeRouteInfo releases the neighbor reservation and the router's
// existing timer and announcement/cache state in the same actor action.
func (r *router) _removeRouteInfo(key publicKey) {
	if timer := r.timers[key]; timer != nil {
		timer.Stop()
	}
	delete(r.infos, key)
	delete(r.timers, key)
	r.quota.remove(key)
	for _, sent := range r.sent {
		delete(sent, key)
	}
	r._resetCache()
}
