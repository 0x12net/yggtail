package node

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"testing"
	"time"

	"github.com/gologme/log"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/endpoints"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/ext"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/linkmgr"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
)

// Lose the initial record broadcast, then deliver just one periodic digest.
func TestDigestRepairsMissingRecords(t *testing.T) {
	a, _ := keys.GenerateMLDSA65()
	b, _ := keys.GenerateMLDSA65()
	third, _ := keys.GenerateMLDSA65()
	m := &manifest.Manifest{Network: manifest.Network{ID: "a1b2c3"}, Nodes: []manifest.Node{{Key: a.IDHex()}, {Key: b.IDHex()}, {Key: third.IDHex()}}}
	initNode := func(k *keys.MLDSA65Identity) *runtimeNode {
		n := &runtimeNode{id: "a1b2c3", self: k.IDHex(), raw: [3]byte{0xa1, 0xb2, 0xc3}}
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
		dest.receiveRecord(a.NodeBytes(), sub, data)
		return nil
	}
	dest.sendRecordMessage = func(_ ed25519.PublicKey, sub byte, data []byte) error {
		source.receiveRecord(b.NodeBytes(), sub, data)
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
	source.sendDigest(b.NodeBytes())
	if dest.records[r.Key].Seq != r.Seq {
		t.Fatal("digest did not repair missing record")
	}
	before := dest.records[r.Key].Seq
	invalid, _ := json.Marshal(map[string]any{"r": []json.RawMessage{raw}})
	dest.receiveRecord(a.NodeBytes(), ext.EndpointRecords, invalid)
	if dest.records[r.Key].Seq != before || len(dest.forward) != 1 {
		t.Fatal("duplicate record caused another update")
	}
}

func TestBeaconPeerRequiresMember(t *testing.T) {
	a, _ := keys.GenerateMLDSA65()
	b, _ := keys.GenerateMLDSA65()
	n := &runtimeNode{id: "a1b2c3", self: a.IDHex(), raw: [3]byte{0xa1, 0xb2, 0xc3}}
	stranger := b.NodeBytes()
	n.setView(nil, nil)
	if !n.beaconPeer(stranger) {
		t.Fatal("without a manifest any key is dialed")
	}
	n.setView(&manifest.Manifest{Network: manifest.Network{ID: "a1b2c3"}, Nodes: []manifest.Node{{Key: a.IDHex()}}}, []byte("m"))
	if n.beaconPeer(stranger) || !n.beaconPeer(a.NodeBytes()) {
		t.Fatal("membership ignored")
	}
}

// A message carries at most one record per key (task 7.3): a later
// copy is refused before its signature is checked, so a forged first copy
// hides a valid second one, and repeated copies cost one verification.
func TestEndpointRecordsOnePerKey(t *testing.T) {
	self, _ := keys.GenerateMLDSA65()
	sender, _ := keys.GenerateMLDSA65()
	first, _ := keys.GenerateMLDSA65()
	second, _ := keys.GenerateMLDSA65()
	m := &manifest.Manifest{Network: manifest.Network{ID: "a1b2c3"}, Nodes: []manifest.Node{{Key: self.IDHex()}, {Key: sender.IDHex()}, {Key: first.IDHex()}, {Key: second.IDHex()}}}
	n := &runtimeNode{id: "a1b2c3", self: self.IDHex(), raw: [3]byte{0xa1, 0xb2, 0xc3}}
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
	issue := func(k *keys.MLDSA65Identity) (endpoints.Record, json.RawMessage) {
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
	from := sender.NodeBytes()
	deliver := func(rs ...json.RawMessage) {
		body, _ := json.Marshal(map[string]any{"r": rs})
		n.receiveRecord(from, ext.EndpointRecords, body)
	}
	deliver(forged, raw1)
	if _, ok := n.records[r1.Key]; ok {
		t.Fatal("a second copy of one key was verified")
	}
	copies := []json.RawMessage{raw2}
	for range min(200, (ext.MaxBodySize-len(raw2)-10)/(len(raw1)+1)) {
		copies = append(copies, raw1)
	}
	deliver(copies...)
	if n.records[r1.Key].Seq != r1.Seq || n.records[r2.Key].Seq != r2.Seq {
		t.Fatal("valid records of different members were not saved")
	}
}

// A batch of new records costs one verification per record, one linkmgr
// update and at most one interface scan; the same batch replayed costs no
// verification and no update (S-10, F-01).
func TestEndpointRecordBatchCost(t *testing.T) {
	self, _ := keys.GenerateMLDSA65()
	sender, _ := keys.GenerateMLDSA65()
	nodes := []manifest.Node{{Key: self.IDHex()}, {Key: sender.IDHex()}}
	var batch []json.RawMessage
	dir := t.TempDir()
	for range 64 {
		k, _ := keys.GenerateMLDSA65()
		nodes = append(nodes, manifest.Node{Key: k.IDHex()})
		_, raw, err := endpoints.Issue(dir, "a1b2c3", k, []string{"tls://203.0.113.10:23235"}, "unknown", false)
		if err != nil {
			t.Fatal(err)
		}
		batch = append(batch, raw)
	}
	m := &manifest.Manifest{Network: manifest.Network{ID: "a1b2c3"}, Nodes: nodes}
	n := &runtimeNode{id: "a1b2c3", self: self.IDHex(), raw: [3]byte{0xa1, 0xb2, 0xc3}}
	n.setView(m, nil)
	n.initRecords(self)
	n.sendRecordMessage = func(ed25519.PublicKey, byte, []byte) error { return nil }
	n.manager = linkmgr.New(&dialRecorder{}, n.self, 1, time.Minute, nil)

	var verified, updates, scans int
	defer func(v func([]byte, string, func(string, uint64) bool) (endpoints.Record, error), s func() []netip.Prefix, u func(*linkmgr.Manager, map[string][]string, []string, []netip.Prefix)) {
		verifyRecord, scanPrefixes, managerUpdate = v, s, u
	}(verifyRecord, scanPrefixes, managerUpdate)
	verifyRecord = func(raw []byte, id string, accept func(string, uint64) bool) (endpoints.Record, error) {
		return endpoints.VerifyIf(raw, id, func(k string, seq uint64) bool {
			ok := accept(k, seq)
			if ok {
				verified++
			}
			return ok
		})
	}
	scanPrefixes = func() []netip.Prefix { scans++; return nil }
	update := managerUpdate
	managerUpdate = func(m *linkmgr.Manager, r map[string][]string, b []string, p []netip.Prefix) {
		updates++
		update(m, r, b, p)
	}

	n.mu.Lock()
	defer func() {
		n.stopped = true
		if n.flush != nil {
			n.flush.Stop()
		}
		n.mu.Unlock()
	}()
	deliver := func(rs []json.RawMessage) {
		body, _ := json.Marshal(map[string]any{"r": rs})
		n.receiveRecord(sender.NodeBytes(), ext.EndpointRecords, body)
	}
	// Four messages of 16 records: one update per message.
	for start := 0; start < len(batch); start += 16 {
		deliver(batch[start : start+16])
	}
	if len(n.records) != 64 || verified != 64 || updates != 4 || scans != 1 {
		t.Fatalf("new batch: %d records, %d verifications, %d updates, %d scans", len(n.records), verified, updates, scans)
	}
	verified, updates = 0, 0
	for range 10 {
		for start := 0; start < len(batch); start += 16 {
			deliver(batch[start : start+16])
		}
	}
	if verified != 0 || updates != 0 || scans != 1 {
		t.Fatalf("replayed batch: %d verifications, %d updates, %d scans", verified, updates, scans)
	}
	// The prefixes are read again once the scan interval has passed.
	n.prefixesAt = time.Now().Add(-scanInterval)
	n.updateManager()
	if scans != 2 {
		t.Fatal("prefix cache not refreshed after the scan interval")
	}
}

// A failing interface read is retried after the scan interval, not on every
// tick (F-01).
func TestRefreshRecordsReadErrorWaits(t *testing.T) {
	self, _ := keys.GenerateMLDSA65()
	n := &runtimeNode{id: "a1b2c3", self: self.IDHex(), raw: [3]byte{0xa1, 0xb2, 0xc3}, log: log.New(io.Discard, "", 0)}
	n.setView(&manifest.Manifest{Network: manifest.Network{ID: "a1b2c3"}, Nodes: []manifest.Node{{Key: self.IDHex()}}}, nil)
	n.initRecords(self)
	reads := 0
	defer func(f func(string) ([]netip.Addr, error)) { localIPs = f }(localIPs)
	localIPs = func(string) ([]netip.Addr, error) { reads++; return nil, errors.New("netlink") }
	now := time.Now()
	n.refreshRecords(now)
	n.refreshRecords(now.Add(time.Second))
	if reads != 1 {
		t.Fatal("interface reads within the interval:", reads)
	}
	n.refreshRecords(now.Add(scanInterval))
	if reads != 2 {
		t.Fatal("no retry after the interval:", reads)
	}
}

// A peers.cache re-indented by a tool (jq, an editor) keeps its records.
func TestIndentedCacheRecordsLoad(t *testing.T) {
	a, _ := keys.GenerateMLDSA65()
	other, _ := keys.GenerateMLDSA65()
	m := &manifest.Manifest{Network: manifest.Network{ID: "a1b2c3"}, Nodes: []manifest.Node{{Key: a.IDHex()}, {Key: other.IDHex()}}}
	r, raw, err := endpoints.Issue(t.TempDir(), "a1b2c3", other, []string{"tls://203.0.113.10:23235"}, "unknown", false)
	if err != nil {
		t.Fatal(err)
	}
	var indented bytes.Buffer
	if err := json.Indent(&indented, raw, "", "  "); err != nil {
		t.Fatal(err)
	}
	n := &runtimeNode{id: "a1b2c3", self: a.IDHex(), raw: [3]byte{0xa1, 0xb2, 0xc3}}
	n.setView(m, nil)
	n.cache.Records = map[string]json.RawMessage{r.Key: indented.Bytes()}
	n.initRecords(a)
	if n.records[r.Key].Seq != r.Seq || !bytes.Equal(n.cache.Records[r.Key], raw) {
		t.Fatal("indented cached record dropped")
	}
}
