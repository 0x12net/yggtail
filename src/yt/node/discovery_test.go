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

// A message carries at most one record per key (PLAN.md task 7.3): a later
// copy is refused before its signature is checked, so a forged first copy
// hides a valid second one, and 200 replays cost one verification.
func TestEndpointRecordsOnePerKey(t *testing.T) {
	self, _ := keys.Generate()
	sender, _ := keys.Generate()
	first, _ := keys.Generate()
	second, _ := keys.Generate()
	m := &manifest.Manifest{Network: manifest.Network{ID: "a1b2c3"}, Nodes: []manifest.Node{{Key: keys.PublicHex(self)}, {Key: keys.PublicHex(sender)}, {Key: keys.PublicHex(first)}, {Key: keys.PublicHex(second)}}}
	n := &runtimeNode{id: "a1b2c3", self: keys.PublicHex(self), raw: [3]byte{0xa1, 0xb2, 0xc3}}
	n.setView(m, nil)
	n.initRecords(self)
	n.sendRecordMessage = func(ed25519.PublicKey, byte, []byte) error { return nil }
	n.mu.Lock()
	defer func() {
		n.stopped = true
		if n.flush != nil {
			n.flush.Stop()
		}
		n.mu.Unlock()
	}()
	issue := func(k ed25519.PrivateKey) (endpoints.Record, json.RawMessage) {
		r, raw, err := endpoints.Issue(t.TempDir(), "a1b2c3", k, []string{"tls://203.0.113.10:23235"}, "unknown", false)
		if err != nil {
			t.Fatal(err)
		}
		return r, raw
	}
	r1, raw1 := issue(first)
	r2, raw2 := issue(second)
	var env struct {
		V       int                  `json:"v"`
		Payload []byte               `json:"payload"`
		Sigs    []manifest.Signature `json:"sigs"`
	}
	if err := json.Unmarshal(raw1, &env); err != nil {
		t.Fatal(err)
	}
	env.Sigs[0].Sig[0] ^= 1
	forged, _ := json.Marshal(env)
	from := sender.Public().(ed25519.PublicKey)
	deliver := func(rs ...json.RawMessage) {
		body, _ := json.Marshal(map[string]any{"r": rs})
		n.receiveRecord(from, ext.EndpointRecords, body)
	}
	deliver(forged, raw1)
	if _, ok := n.records[r1.Key]; ok {
		t.Fatal("a second copy of one key was verified")
	}
	copies := []json.RawMessage{raw2}
	for range 200 {
		copies = append(copies, raw1)
	}
	deliver(copies...)
	if n.records[r1.Key].Seq != r1.Seq || n.records[r2.Key].Seq != r2.Seq {
		t.Fatal("valid records of different members were not saved")
	}
}
