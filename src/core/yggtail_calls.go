package core

import (
	"encoding/hex"
	"net/url"
	"slices"
	"strings"

	"github.com/Arceliar/phony"
)

// RemoveCall removes an outbound peer like RemovePeer, but only the call that
// was added with the same ?key= pins as u. Core keeps one outbound link per
// transport URI and source interface, query dropped, so after a caller's call
// fails another caller may dial the same URI for another key; RemovePeer would
// then close that link. A caller that removes the call it added uses
// RemoveCall with the URI it added (yggtail, section 11 item 2, D-25).
func (c *Core) RemoveCall(u *url.URL, sintf string) error {
	pins, err := c.links.pins(u)
	if err != nil {
		return err
	}
	var retErr error = ErrLinkNotConfigured
	phony.Block(&c.links, func() {
		lu := urlForLinkInfo(*u)
		state := c.links._links[linkInfo{uri: lu.String(), sintf: sintf}]
		if state == nil || state.linkType == linkTypeIncoming || state.pins != pinSet(pins) {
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
