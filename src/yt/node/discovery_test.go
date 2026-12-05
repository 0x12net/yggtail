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
	m := &manifest.Manifest{Network: manifest.Network{ID: "a1b2c3"}, Nodes: []manifest.Node{{Key: keys.PublicHex(a)}, {Key: keys.PublicHex(b)}, {Key: keys.PublicHex(third)}}}
	initNode := func(k ed25519.PrivateKey) *runtimeNode {
		n := &runtimeNode{id: "a1b2c3", self: keys.PublicHex(k), raw: [3]byte{0xa1, 0xb2, 0xc3}}
		n.setView(m, nil)
		n.initRecords(k)
		return n
	}
	source, dest := initNode(a), initNode(b)
	r, raw, err := endpoints.Issue(t.TempDir(), "a1b2c3", third, []string{"tls://203.0.113.10:23235"}, "unknown", false)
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

func TestBeaconPeerRequiresMember(t *testing.T) {
	a, _ := keys.Generate()
	b, _ := keys.Generate()
	n := &runtimeNode{id: "a1b2c3", self: keys.PublicHex(a), raw: [3]byte{0xa1, 0xb2, 0xc3}}
	stranger := b.Public().(ed25519.PublicKey)
	n.setView(nil, nil)
	if !n.beaconPeer(stranger) {
		t.Fatal("without a manifest any key is dialed")
	}
	n.setView(&manifest.Manifest{Network: manifest.Network{ID: "a1b2c3"}, Nodes: []manifest.Node{{Key: keys.PublicHex(a)}}}, []byte("m"))
	if n.beaconPeer(stranger) || !n.beaconPeer(a.Public().(ed25519.PublicKey)) {
		t.Fatal("membership ignored")
	}
}
