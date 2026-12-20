package node

import (
	"encoding/hex"
	"testing"

	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
)

// The session policy runs 14 times per datagram (block 21.4).
func BenchmarkAllowSession(b *testing.B) {
	self, member := testKey(1), testKey(2)
	n := &runtimeNode{self: hex.EncodeToString(self)}
	n.storeTestView(&membership{active: true, members: map[string]manifest.Node{n.self: {}, hex.EncodeToString(member): {}}})
	id := types.NodeID(member)
	b.ReportAllocs()
	for b.Loop() {
		if !n.allowSession(id, true, nil, true, false, false) {
			b.Fatal("refused")
		}
	}
}
