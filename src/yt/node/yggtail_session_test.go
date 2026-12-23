package node

import (
	"crypto/ed25519"
	"encoding/hex"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/ext"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
)

func TestSessionAdmission(t *testing.T) {
	self, member, other := testKey(1), testKey(2), testKey(3)
	n := &runtimeNode{self: hex.EncodeToString(self)}
	n.storeTestView(&membership{active: true, members: map[string]manifest.Node{n.self: {}, hex.EncodeToString(member): {}}})
	for _, outgoing := range []bool{false, true} {
		for _, data := range []bool{false, true} {
			if !n.allowSession(types.NodeID(member), outgoing, nil, data, false, false) || n.allowSession(types.NodeID(other), outgoing, nil, data, false, false) || n.allowSession(types.NodeID(self), outgoing, nil, data, false, false) {
				t.Fatal("active membership policy")
			}
		}
	}
	n.grace.Store(hex.EncodeToString(other), time.Now().Add(time.Second))
	sub := byte(ext.ManifestGet)
	if n.allowSession(types.NodeID(other), false, &sub, false, false, false) {
		t.Fatal("grace admitted without authenticated neighbor")
	}
	for _, sub := range allSubtypes {
		if got := n.allowSession(types.NodeID(other), false, &sub, false, true, false); got != (sub == ext.ManifestGet) {
			t.Fatalf("grace inbound %#x", sub)
		}
		if got := n.allowSession(types.NodeID(other), true, &sub, false, true, false); got != (sub == ext.ManifestHave || sub == ext.ManifestData) {
			t.Fatalf("grace outbound %#x", sub)
		}
	}
	n.grace.Store(hex.EncodeToString(other), time.Now().Add(-time.Second))
	if n.allowSession(types.NodeID(other), false, nil, false, true, true) {
		t.Fatal("expired grace")
	}
	n.storeTestView(&membership{members: map[string]manifest.Node{}})
	if n.allowSession(types.NodeID(member), true, nil, false, false, false) {
		t.Fatal("pending admitted without authenticated outbound neighbor")
	}
	if n.allowSession(types.NodeID(member), false, nil, false, true, false) {
		t.Fatal("pending admitted inbound-only neighbor")
	}
	for _, sub := range allSubtypes {
		if got := n.allowSession(types.NodeID(member), false, &sub, false, true, true); got != ext.IsManifest(sub) {
			t.Fatalf("pending subtype %#x", sub)
		}
	}
}

// storeTestView fills the NodeID index of a hand-built view, as setView does.
func (n *runtimeNode) storeTestView(v *membership) {
	v.ids = map[types.NodeID]struct{}{}
	for key := range v.members {
		if id, err := keys.ParseNodeID(key); err == nil {
			v.ids[id] = struct{}{}
		}
	}
	v.selfID, _ = keys.ParseNodeID(n.self)
	n.view.Store(v)
}

// A view whose NodeID index misses a member refuses it: the index is the
// only source of the per-packet check.
func TestSessionPolicyUsesIndex(t *testing.T) {
	self, member := testKey(1), testKey(2)
	n := &runtimeNode{self: hex.EncodeToString(self)}
	n.view.Store(&membership{active: true, members: map[string]manifest.Node{n.self: {}, hex.EncodeToString(member): {}}})
	if n.allowSession(types.NodeID(member), true, nil, true, false, false) {
		t.Fatal("member admitted without the NodeID index")
	}
	n.storeTestView(n.view.Load())
	if !n.allowSession(types.NodeID(member), true, nil, true, false, false) {
		t.Fatal("indexed member refused")
	}
}

func TestAdmitsSource(t *testing.T) {
	member, other := testKey(2), testKey(3)
	view := func(active bool, keys ...ed25519.PublicKey) *membership {
		v := &membership{active: active, ids: map[types.NodeID]struct{}{}}
		for _, k := range keys {
			v.ids[types.NodeID(k)] = struct{}{}
		}
		return v
	}
	if v := view(true, member); !v.admitsSource(member) || v.admitsSource(other) || v.admitsSource(member[:31]) || v.admitsSource(nil) {
		t.Fatal("active view")
	}
	if view(false, member).admitsSource(member) {
		t.Fatal("traffic admitted while this node is not a member")
	}
	if view(true, other).admitsSource(member) {
		t.Fatal("removed member admitted")
	}
}
