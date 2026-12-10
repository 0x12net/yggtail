package node

import (
	"encoding/hex"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/ext"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
)

func TestSessionAdmission(t *testing.T) {
	self, member, other := testKey(1), testKey(2), testKey(3)
	n := &runtimeNode{self: hex.EncodeToString(self)}
	n.view.Store(&membership{active: true, members: map[string]manifest.Node{n.self: {}, hex.EncodeToString(member): {}}})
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
	n.view.Store(&membership{members: map[string]manifest.Node{}})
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
