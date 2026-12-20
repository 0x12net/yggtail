package core

import (
	"encoding/hex"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/Arceliar/phony"
)

// CallID names one outbound call added by [Core.Call]. The zero CallID names
// no call: Call returns it with every error, and links added by AddPeer,
// CallPeer or the config carry it, so RemoveCall never matches them.
type CallID uint64

// callIDs numbers calls; ids are unique within the process, so an id of one
// core never matches a call of another.
var callIDs atomic.Uint64

// add is upstream's links.add: a call without an id (yggtail, section 11
// item 2).
func (l *links) add(u *url.URL, sintf string, linkType linkType) error {
	return l.addCall(u, sintf, linkType, 0)
}

// Call calls a peer once, like CallPeer, and returns the id of this call for
// RemoveCall. When the transport URI and source interface already hold an
// outbound link (ErrLinkAlreadyConfigured), that link is another call's and
// the zero CallID is returned: the caller added nothing and has nothing to
// remove (yggtail, section 11 item 2, D-27).
func (c *Core) Call(u *url.URL, sintf string) (CallID, error) {
	id := CallID(callIDs.Add(1))
	if err := c.links.addCall(u, sintf, linkTypeEphemeral, id); err != nil {
		return 0, err
	}
	return id, nil
}

// RemoveCall removes the outbound call id that Call added for u and sintf,
// like RemovePeer, and nothing else. Core keeps one outbound link per
// transport URI and source interface, query dropped, so after a caller's call
// fails another caller may dial the same URI, even for the same key; matching
// by URI or pins would then close that caller's link. A stale or zero id
// returns ErrLinkNotConfigured (yggtail, section 11 item 2, D-25, D-27).
func (c *Core) RemoveCall(u *url.URL, sintf string, id CallID) error {
	if id == 0 {
		return ErrLinkNotConfigured
	}
	return c.links.removeOutbound(u, sintf, func(state *link) bool { return state.call == id })
}

// RemovePinnedCall removes the outbound link on u and sintf if its call was
// added with the same ?key= pins as u, whoever added it. It is for a caller
// that closes the link to a key, not for one that ends its own call, which
// uses RemoveCall (yggtail, section 11 item 2, D-25).
func (c *Core) RemovePinnedCall(u *url.URL, sintf string) error {
	pins, err := c.links.pins(u)
	if err != nil {
		return err
	}
	return c.links.removeOutbound(u, sintf, func(state *link) bool { return state.pins == pinSet(pins) })
}

// removeOutbound cancels and closes the outbound link on u and sintf if match
// accepts it, as links.remove does.
func (l *links) removeOutbound(u *url.URL, sintf string, match func(*link) bool) error {
	var retErr error = ErrLinkNotConfigured
	phony.Block(l, func() {
		lu := urlForLinkInfo(*u)
		state := l._links[linkInfo{uri: lu.String(), sintf: sintf}]
		if state == nil || state.linkType == linkTypeIncoming || !match(state) {
			return
		}
		state.cancel()
		retErr = nil
		if conn := state._conn; conn != nil {
			retErr = conn.Close()
		}
	})
	return retErr
}

// pins parses the ?key= pins of u as links.add does.
func (l *links) pins(u *url.URL) (map[keyArray]struct{}, error) {
	var out map[keyArray]struct{}
	for _, pubkey := range u.Query()["key"] {
		b, err := hex.DecodeString(pubkey)
		if err != nil || l.core.inlineIdentity() && (len(b) != 32 || pubkey != strings.ToLower(pubkey)) {
			return nil, ErrLinkPinnedKeyInvalid
		}
		var k keyArray
		copy(k[:], b)
		if out == nil {
			out = map[keyArray]struct{}{}
		}
		out[k] = struct{}{}
	}
	return out, nil
}

// pinSet is a canonical form of a pin set, stored with each outbound call.
func pinSet(pins map[keyArray]struct{}) string {
	keys := make([]string, 0, len(pins))
	for k := range pins {
		keys = append(keys, string(k[:]))
	}
	slices.Sort(keys)
	return strings.Join(keys, "")
}
