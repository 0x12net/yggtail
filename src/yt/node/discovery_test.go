package node

import (
	"crypto/ed25519"
	"encoding/json"
	"testing"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/endpoints"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/ext"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
)

// Lose the initial record broadcast, then deliver just one periodic digest.
func TestDigestRepairsMissingRecords(t *testing.T) {
	a, _ := keys.Generate()
	b, _ := keys.Generate()
	third, _ := keys.Generate()
	m := &manifest.Manifest{Network: manifest.Network{ID: "3c"}, Nodes: []manifest.Node{{Key: keys.PublicHex(a)}, {Key: keys.PublicHex(b)}, {Key: keys.PublicHex(third)}}}
	initNode := func(k ed25519.PrivateKey) *runtimeNode {
		n := &runtimeNode{id: "3c", self: keys.PublicHex(k), prefix: []byte{0xfd, 0x5a, 0x3c}}
		n.setView(m, nil)
		n.initRecords(k)
		return n
	}
	source, dest := initNode(a), initNode(b)
	r, raw, err := endpoints.Issue(t.TempDir(), "3c", third, []string{"tls://203.0.113.10:23100"}, "unknown", false)
	if err != nil {
		t.Fatal(err)
	}
	source.records[r.Key] = r
	source.cache.Records[r.Key] = raw
	source.sendRecordMessage = func(_ ed25519.PublicKey, sub byte, data []byte) error {
		dest.receiveRecord(a.Public().(ed25519.PublicKey), sub, data)
		return nil
	}
	dest.sendRecordMessage = func(_ ed25519.PublicKey, sub byte, data []byte) error {
		source.receiveRecord(b.Public().(ed25519.PublicKey), sub, data)
		return nil
	}
	// Skip batching while the synchronous fake link is inside the transaction.
	dest.mu.Lock()
	defer func() {
		dest.stopped = true
		if dest.flush != nil {
			dest.flush.Stop()
		}
		dest.mu.Unlock()
	}()
	source.sendDigest(b.Public().(ed25519.PublicKey))
	if dest.records[r.Key].Seq != r.Seq {
		t.Fatal("digest did not repair missing record")
	}
	before := dest.records[r.Key].Seq
	invalid, _ := json.Marshal(map[string]any{"r": []json.RawMessage{raw}})
	dest.receiveRecord(a.Public().(ed25519.PublicKey), ext.EndpointRecords, invalid)
	if dest.records[r.Key].Seq != before || len(dest.forward) != 1 {
		t.Fatal("duplicate record caused another update")
	}
}
