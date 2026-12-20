package core

import (
	"encoding/hex"
	"errors"
	"net/url"
	"testing"
	"time"
)

func pinnedURL(u *url.URL, key []byte) *url.URL {
	v := *u
	v.RawQuery = "key=" + hex.EncodeToString(key)
	return &v
}

// awaitOutbound waits until a has an up outbound link on transport URI u, or
// with up false until it has no outbound entry there at all.
func awaitOutbound(t *testing.T, a *Core, u *url.URL, up bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		var found bool
		for _, p := range a.GetPeers() {
			if !p.Inbound && p.URI == u.String() && (p.Up || !up) {
				found = true
			}
		}
		if found == up {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("outbound link on %s: want up=%v", u, up)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// D-25: a call pinned to one key fails and leaves the transport URI free; a
// later call of another caller to the same URI and its real key comes up. The
// first caller ending its call must not close that link. RemovePeer, which
// matches the transport URI only, does; RemoveCall matches the pin as well.
func TestRemoveCallKeepsAnotherCallersLink(t *testing.T) {
	for _, legacy := range []bool{true, false} {
		a, _ := newSharedQUICNode(t)
		b, ub := newSharedQUICNode(t)
		c, _ := newSharedQUICNode(t)

		wrong := pinnedURL(ub, c.PublicKey()) // a member names b's endpoint under c's key
		require_NoError(t, a.CallPeer(wrong, ""))
		awaitOutbound(t, a, ub, false)
		right := pinnedURL(ub, b.PublicKey())
		require_NoError(t, a.CallPeer(right, ""))
		awaitOutbound(t, a, ub, true)

		if legacy {
			// The behavior before the fix: the link of the other call goes.
			require_NoError(t, a.RemovePeer(wrong, ""))
			awaitOutbound(t, a, ub, false)
			continue
		}
		if err := a.RemoveCall(wrong, ""); !errors.Is(err, ErrLinkNotConfigured) {
			t.Fatalf("remove of a foreign call: %v", err)
		}
		if err := a.RemoveCall(ub, ""); !errors.Is(err, ErrLinkNotConfigured) {
			t.Fatalf("remove without the pin: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
		awaitOutbound(t, a, ub, true)
		require_NoError(t, a.RemoveCall(right, ""))
		awaitOutbound(t, a, ub, false)
	}
}

// An unpinned call is removed only by an unpinned RemoveCall; a malformed pin
// is refused as CallPeer refuses it.
func TestRemoveCallPins(t *testing.T) {
	a, _ := newSharedQUICNode(t)
	b, ub := newSharedQUICNode(t)
	require_NoError(t, a.AddPeer(ub, ""))
	awaitOutbound(t, a, ub, true)
	if err := a.RemoveCall(pinnedURL(ub, b.PublicKey()), ""); !errors.Is(err, ErrLinkNotConfigured) {
		t.Fatalf("pinned remove of an unpinned call: %v", err)
	}
	bad := *ub
	bad.RawQuery = "key=zz"
	if err := a.RemoveCall(&bad, ""); !errors.Is(err, ErrLinkPinnedKeyInvalid) {
		t.Fatalf("malformed pin: %v", err)
	}
	require_NoError(t, a.RemoveCall(ub, ""))
	awaitOutbound(t, a, ub, false)
}
