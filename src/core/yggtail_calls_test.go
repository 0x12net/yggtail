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
// matches the transport URI only, does; RemoveCall matches the call's id.
func TestRemoveCallKeepsAnotherCallersLink(t *testing.T) {
	for _, legacy := range []bool{true, false} {
		a, _ := newSharedQUICNode(t)
		b, ub := newSharedQUICNode(t)
		c, _ := newSharedQUICNode(t)

		wrong := pinnedURL(ub, c.PublicKey()) // a member names b's endpoint under c's key
		first, err := a.Call(wrong, "")
		require_NoError(t, err)
		awaitOutbound(t, a, ub, false)
		right := pinnedURL(ub, b.PublicKey())
		second, err := a.Call(right, "")
		require_NoError(t, err)
		awaitOutbound(t, a, ub, true)

		if legacy {
			// The behavior before the fix: the link of the other call goes.
			require_NoError(t, a.RemovePeer(wrong, ""))
			awaitOutbound(t, a, ub, false)
			continue
		}
		if err := a.RemoveCall(wrong, "", first); !errors.Is(err, ErrLinkNotConfigured) {
			t.Fatalf("remove of a foreign call: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
		awaitOutbound(t, a, ub, true)
		require_NoError(t, a.RemoveCall(right, "", second))
		awaitOutbound(t, a, ub, false)
	}
}

// D-27: caller A's call to b fails (here by a password b does not share);
// caller B then dials the same URI with the same pin and links. The two calls
// differ in nothing core keys or pins by, so only the call id tells them
// apart: A ending its call leaves B's link up, and B's removal works.
func TestRemoveCallSamePin(t *testing.T) {
	a, _ := newSharedQUICNode(t)
	b, ub := newSharedQUICNode(t)
	right := pinnedURL(ub, b.PublicKey())
	failing := *right
	failing.RawQuery += "&password=other"

	first, err := a.Call(&failing, "")
	require_NoError(t, err)
	awaitOutbound(t, a, ub, false)
	second, err := a.Call(right, "")
	require_NoError(t, err)
	if first == 0 || second == 0 || first == second {
		t.Fatalf("call ids %d, %d", first, second)
	}
	awaitOutbound(t, a, ub, true)
	if err := a.RemoveCall(right, "", first); !errors.Is(err, ErrLinkNotConfigured) {
		t.Fatalf("a failed call removed another call with the same pin: %v", err)
	}
	time.Sleep(200 * time.Millisecond)
	awaitOutbound(t, a, ub, true)
	require_NoError(t, a.RemoveCall(right, "", second))
	awaitOutbound(t, a, ub, false)
}

// A stale id, of a call its caller removed, does not remove a newer call on
// the same URI; nor does the zero id, which Call returns when the URI already
// holds a link: that link belongs to whoever added it.
func TestRemoveCallStaleID(t *testing.T) {
	a, _ := newSharedQUICNode(t)
	b, ub := newSharedQUICNode(t)
	right := pinnedURL(ub, b.PublicKey())

	old, err := a.Call(right, "")
	require_NoError(t, err)
	awaitOutbound(t, a, ub, true)
	require_NoError(t, a.RemoveCall(right, "", old))
	awaitOutbound(t, a, ub, false)

	newer, err := a.Call(right, "")
	require_NoError(t, err)
	awaitOutbound(t, a, ub, true)
	dup, err := a.Call(right, "")
	if !errors.Is(err, ErrLinkAlreadyConfigured) || dup != 0 {
		t.Fatalf("second call on a held URI: %d, %v", dup, err)
	}
	for _, id := range []CallID{old, dup} {
		if err := a.RemoveCall(right, "", id); !errors.Is(err, ErrLinkNotConfigured) {
			t.Fatalf("id %d removed call %d: %v", id, newer, err)
		}
	}
	time.Sleep(200 * time.Millisecond)
	awaitOutbound(t, a, ub, true)
	require_NoError(t, a.RemoveCall(right, "", newer))
	awaitOutbound(t, a, ub, false)
}

// A link added without Call (AddPeer, CallPeer) has no id, so RemoveCall
// never removes it.
func TestRemoveCallSkipsUnnumbered(t *testing.T) {
	a, _ := newSharedQUICNode(t)
	_, ub := newSharedQUICNode(t)
	require_NoError(t, a.CallPeer(ub, ""))
	awaitOutbound(t, a, ub, true)
	for _, id := range []CallID{0, CallID(callIDs.Load())} {
		if err := a.RemoveCall(ub, "", id); !errors.Is(err, ErrLinkNotConfigured) {
			t.Fatalf("id %d removed an unnumbered call: %v", id, err)
		}
	}
	require_NoError(t, a.RemovePinnedCall(ub, ""))
	awaitOutbound(t, a, ub, false)
}

// RemovePinnedCall removes the link of the call with the same pins, whoever
// added it: an unpinned call only by an unpinned URI; a malformed pin is
// refused as CallPeer refuses it.
func TestRemovePinnedCall(t *testing.T) {
	a, _ := newSharedQUICNode(t)
	b, ub := newSharedQUICNode(t)
	require_NoError(t, a.AddPeer(ub, ""))
	awaitOutbound(t, a, ub, true)
	if err := a.RemovePinnedCall(pinnedURL(ub, b.PublicKey()), ""); !errors.Is(err, ErrLinkNotConfigured) {
		t.Fatalf("pinned remove of an unpinned call: %v", err)
	}
	bad := *ub
	bad.RawQuery = "key=zz"
	if err := a.RemovePinnedCall(&bad, ""); !errors.Is(err, ErrLinkPinnedKeyInvalid) {
		t.Fatalf("malformed pin: %v", err)
	}
	require_NoError(t, a.RemovePinnedCall(ub, ""))
	awaitOutbound(t, a, ub, false)

	right := pinnedURL(ub, b.PublicKey())
	_, err := a.Call(right, "")
	require_NoError(t, err)
	awaitOutbound(t, a, ub, true)
	require_NoError(t, a.RemovePinnedCall(right, ""))
	awaitOutbound(t, a, ub, false)
}
