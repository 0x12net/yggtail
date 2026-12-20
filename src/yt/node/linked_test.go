package node

import (
	"crypto/ed25519"
	"io"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/gologme/log"
	"github.com/yggdrasil-network/yggdrasil-go/src/core"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/config"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/ext"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/trust"
)

// linkedMsg is an ext message a linked peer received from the node.
type linkedMsg struct {
	sub  byte
	body []byte
}

// linkedPeer is a member core with a live tls link to the node under test.
type linkedPeer struct {
	id   *keys.MLDSA65Identity
	core *core.Core
	msgs chan linkedMsg
}

func (p *linkedPeer) key() string              { return p.id.IDHex() }
func (p *linkedPeer) bytes() ed25519.PublicKey { return p.id.NodeBytes() }

// expect returns the next message of subtype sub, skipping other subtypes.
func (p *linkedPeer) expect(t *testing.T, sub byte) []byte {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		select {
		case m := <-p.msgs:
			if m.sub == sub {
				return m.body
			}
		case <-deadline:
			t.Fatalf("no message %#x from the node", sub)
		}
	}
}

// linkedFixture is an active node with a trust store, its own core
// filtered by allowKey and allowSession, and live links to member peers.
type linkedFixture struct {
	n     *runtimeNode
	root  *keys.MLDSA65Identity
	self  *keys.MLDSA65Identity
	peers []*linkedPeer
}

// sign returns a root-signed manifest listing the given nodes.
func (f *linkedFixture) sign(t *testing.T, serial uint64, nodes ...*keys.MLDSA65Identity) []byte {
	t.Helper()
	m := manifest.Manifest{V: manifest.Version, Network: manifest.Network{ID: "a1b2c3", Serial: serial, BaseDomain: "home"},
		RootKeys: []keys.RootID{f.root.RootID()}, ACL: []manifest.Rule{{From: []string{"*"}, To: []string{"*"}, Ports: []string{"tcp/22"}}}}
	for i, k := range nodes {
		m.Nodes = append(m.Nodes, manifest.Node{Name: "n" + string(rune('a'+i)), Key: k.IDHex()})
	}
	raw, err := manifest.Sign(&m, f.root)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func linkedRead(c *core.Core) {
	for buf := make([]byte, 65535); ; {
		if _, _, err := c.ReadFrom(buf); err != nil {
			return
		}
	}
}

func newLinkedFixture(t *testing.T, peers int) *linkedFixture {
	t.Helper()
	f := &linkedFixture{root: generateRoot(t), self: generate(t)}
	all := []*keys.MLDSA65Identity{f.self}
	for range peers {
		p := &linkedPeer{id: generate(t), msgs: make(chan linkedMsg, 256)}
		f.peers = append(f.peers, p)
		all = append(all, p.id)
	}
	dir := t.TempDir()
	if err := trust.Initialize(dir, "a1b2c3", []keys.RootID{f.root.RootID()}); err != nil {
		t.Fatal(err)
	}
	store, err := trust.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Accept(f.sign(t, 1, all...), ""); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.DNS.Enabled = false
	cfg.NAT.UPnP = false
	n := &runtimeNode{id: "a1b2c3", dir: dir, raw: [3]byte{0xa1, 0xb2, 0xc3}, self: f.self.IDHex(), cfg: cfg, store: store,
		log: log.New(io.Discard, "", 0), peers: map[string]bool{}, offers: map[string]offer{}, requests: map[string]*request{},
		failed: map[string]time.Time{}, warmup: map[string]time.Time{}}
	_, m, envelope := store.Snapshot()
	n.setView(m, envelope)
	n.initRecords(f.self)
	n.core = testCore(t, f.self, core.SharedQUIC(true), core.KeyFilter(n.allowKey), core.SessionPolicy(n.allowSession))
	n.sendRecordMessage = n.core.SendExt
	n.initNAT(t.Context())
	t.Cleanup(n.natWorkers.Wait)
	go linkedRead(n.core)
	for _, p := range f.peers {
		p.core = testCore(t, p.id)
		p.core.SetExtHandler(func(_ ed25519.PublicKey, sub byte, body []byte) {
			select {
			case p.msgs <- linkedMsg{sub, slices.Clone(body)}:
			default:
			}
		})
		go linkedRead(p.core)
		l, err := p.core.Listen(&url.URL{Scheme: "tls", Host: "127.0.0.1:0"}, "")
		if err != nil {
			t.Fatal(err)
		}
		if err := n.core.CallPeer(&url.URL{Scheme: "tls", Host: l.Addr().String()}, ""); err != nil {
			t.Fatal(err)
		}
		for end := time.Now().Add(15 * time.Second); len(p.msgs) == 0; time.Sleep(50 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal("no session with a peer")
			}
			_ = n.core.SendExt(p.bytes(), ext.ManifestHave, []byte("x"))
		}
		for len(p.msgs) > 0 {
			<-p.msgs
		}
	}
	f.n = n
	return f
}

// accept hands raw to the node as gossip does, under n.mu.
func (f *linkedFixture) accept(t *testing.T, raw []byte) {
	t.Helper()
	f.n.mu.Lock()
	err := f.n.accept(raw, "")
	f.n.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
}

// linkIDs returns the IDs of the node's live links to key.
func linkIDs(n *runtimeNode, key ed25519.PublicKey) []string {
	var ids []string
	for _, p := range n.core.GetPeers() {
		if p.Up && p.Key.Equal(key) {
			ids = append(ids, p.LinkID)
		}
	}
	return ids
}

// waitLinks waits until done reports true for the node's links to key.
func waitLinks(t *testing.T, n *runtimeNode, key ed25519.PublicKey, what string, done func([]string) bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !done(linkIDs(n, key)); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%s: links %v", what, linkIDs(n, key))
		}
	}
}
