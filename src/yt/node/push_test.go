package node

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gologme/log"
	upstream "github.com/yggdrasil-network/yggdrasil-go/src/config"
	"github.com/yggdrasil-network/yggdrasil-go/src/core"
	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/config"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/ext"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/trust"
)

func testCore(t *testing.T, key *keys.MLDSA65Identity, opts ...core.SetupOption) *core.Core {
	t.Helper()
	cert, err := upstream.NewIdentityCertificate(key.PrivateKey(), key.ID())
	if err != nil {
		t.Fatal(err)
	}
	defaults := []core.SetupOption{core.Identity{NodeIdentity: key}, core.AuthenticatedHandshake(true),
		core.SessionPolicy(func(types.NodeID, bool, *byte, bool, bool, bool) bool { return true })}
	c, err := core.New(cert, nil, append(defaults, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Stop)
	return c
}

func generateRoot(t *testing.T) *keys.MLDSA65Identity {
	t.Helper()
	k, err := keys.GenerateMLDSA65()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func generate(t *testing.T) *keys.MLDSA65Identity {
	t.Helper()
	k, err := keys.GenerateMLDSA65()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// pushFixture is a pending node that stores manifest serial 1 listing only
// member, as on a node that missed a manifest which adds it.
type pushFixture struct {
	n      *runtimeNode
	root   *keys.MLDSA65Identity
	member *keys.MLDSA65Identity
}

func (f *pushFixture) sign(t *testing.T, id string, serial uint64, signer *keys.MLDSA65Identity) []byte {
	t.Helper()
	m := manifest.Manifest{V: manifest.Version, Network: manifest.Network{ID: id, Serial: serial, BaseDomain: "home"}, RootKeys: []keys.RootID{f.root.RootID()},
		Nodes: []manifest.Node{{Name: "member", Key: f.member.IDHex()}}, ACL: []manifest.Rule{}}
	raw, err := manifest.Sign(&m, signer)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func newPushFixture(t *testing.T) *pushFixture {
	f := &pushFixture{root: generateRoot(t), member: generate(t)}
	dir := t.TempDir()
	if err := trust.Initialize(dir, "a1b2c3", []keys.RootID{f.root.RootID()}); err != nil {
		t.Fatal(err)
	}
	store, err := trust.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	raw := f.sign(t, "a1b2c3", 1, f.root)
	if err := store.Accept(raw, ""); err != nil {
		t.Fatal(err)
	}
	self := generate(t)
	cfg := config.Default()
	cfg.DNS.Enabled = false
	f.n = &runtimeNode{id: "a1b2c3", dir: dir, raw: [3]byte{0xa1, 0xb2, 0xc3}, self: self.IDHex(), cfg: cfg, store: store,
		log: log.New(io.Discard, "", 0), peers: map[string]bool{}, offers: map[string]offer{}, requests: map[string]*request{}}
	_, m, envelope := store.Snapshot()
	f.n.setView(m, envelope)
	f.n.initRecords(self)
	f.n.core = testCore(t, self, core.KeyFilter(f.n.allowKey), core.SessionPolicy(f.n.allowSession), core.ManifestPush(true))
	f.n.core.SetManifestPushHandler(f.n.receivePush)
	return f
}

// pipePush runs one push from ip against n over an in-memory connection.
func pipePush(n *runtimeNode, ip string, send func(net.Conn) error) (byte, error) {
	client, server := net.Pipe()
	done := make(chan struct{})
	defer func() {
		// The handler releases its concurrency slot after the verdict is
		// read; wait for it so that the next push sees a free slot.
		client.Close()
		<-done
	}()
	go func() {
		defer close(done)
		defer server.Close()
		n.receivePush(server, &net.TCPAddr{IP: net.ParseIP(ip), Port: 23235})
	}()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	if err := send(client); err != nil {
		return 0, err
	}
	var verdict [1]byte
	_, err := io.ReadFull(client, verdict[:])
	return verdict[0], err
}

func envelopeSender(raw []byte) func(net.Conn) error {
	return func(c net.Conn) error {
		_, err := c.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(raw))), raw...))
		return err
	}
}

// A newer root-signed manifest pushed over TLS is accepted and announced to
// the node's links (section 6.7).
func TestPushAcceptAndAnnounce(t *testing.T) {
	f := newPushFixture(t)
	n := f.n
	l, err := n.core.Listen(&url.URL{Scheme: "tls", Host: "127.0.0.1:0"}, "")
	if err != nil {
		t.Fatal(err)
	}
	// The pending node links to its member, which records announcements.
	member := testCore(t, f.member)
	ml, err := member.Listen(&url.URL{Scheme: "tls", Host: "127.0.0.1:0"}, "")
	if err != nil {
		t.Fatal(err)
	}
	haves := make(chan offer, 8)
	member.SetExtHandler(func(_ ed25519.PublicKey, sub byte, data []byte) {
		var o offer
		if sub == ext.ManifestHave && json.Unmarshal(data, &o) == nil {
			select {
			case haves <- o:
			default:
			}
		}
	})
	// Core handles protocol packets while its packets are read.
	for _, c := range []*core.Core{n.core, member} {
		go func() {
			buf := make([]byte, 65535)
			for {
				if _, _, err := c.ReadFrom(buf); err != nil {
					return
				}
			}
		}()
	}
	if err := n.core.CallPeer(&url.URL{Scheme: "tls", Host: ml.Addr().String(), RawQuery: "key=" + f.member.IDHex()}, ""); err != nil {
		t.Fatal(err)
	}
	// Wait until the link routes ext messages: probes carry serial 0.
	for deadline := time.Now().Add(10 * time.Second); len(haves) == 0; time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no route to the member")
		}
		_ = n.core.SendExt(f.member.NodeBytes(), ext.ManifestHave, []byte(`{"serial":0,"hash":"probe"}`))
	}
	for len(haves) > 0 {
		<-haves
	}
	raw := f.sign(t, "a1b2c3", 2, f.root)
	pusher := testCore(t, generate(t))
	verdict, err := pusher.PushManifest(context.Background(), &url.URL{Scheme: "tls", Host: l.Addr().String()}, n.core.PublicKey(), raw)
	if err != nil || verdict != pushAccepted {
		t.Fatal(verdict, err)
	}
	if v := n.view.Load(); v.serial != 2 || v.active {
		t.Fatal("pushed manifest not applied", v.serial)
	}
	for timeout := time.After(5 * time.Second); ; {
		select {
		case o := <-haves:
			if o.Serial == 0 { // a late probe
				continue
			}
			if o.Serial != 2 || o.Hash != trust.Hash(raw) {
				t.Fatal("announced", o)
			}
		case <-timeout:
			t.Fatal("accepted manifest not announced")
		}
		break
	}
	// The same push again is not newer; it comes from another address.
	if verdict, err := pipePush(n, "192.0.2.2", envelopeSender(raw)); err != nil || verdict != pushNotNewer {
		t.Fatal("repeat:", verdict, err)
	}
}

func TestPushVerdicts(t *testing.T) {
	f := newPushFixture(t)
	n := f.n
	pad := strings.Repeat("x", manifest.MaxPayload)
	payload := []byte(`{"pad":"` + pad + `"}`)
	signature, err := f.root.SignContext(manifest.ManifestContext, payload)
	if err != nil {
		t.Fatal(err)
	}
	oversized, err := json.Marshal(manifest.Envelope{V: manifest.EnvelopeVersion, Payload: payload, Sigs: []manifest.Signature{{Key: f.root.RootID().String(), Pub: f.root.PublicBytes(), Sig: signature}}})
	if err != nil {
		t.Fatal(err)
	}
	for i, tc := range []struct {
		name    string
		raw     []byte
		verdict byte
		cached  bool
	}{
		{"newer", f.sign(t, "a1b2c3", 3, f.root), pushAccepted, false},
		{"older", f.sign(t, "a1b2c3", 2, f.root), pushNotNewer, false},
		{"foreign signature", f.sign(t, "a1b2c3", 4, generateRoot(t)), pushRejected, false},
		{"wrong id", f.sign(t, "d4e5f6", 5, f.root), pushRejected, true},
		{"oversized", oversized, pushRejected, true},
	} {
		verdict, err := pipePush(n, "192.0.2."+string(rune('1'+i)), envelopeSender(tc.raw))
		if err != nil || verdict != tc.verdict || n.store.Rejected(trust.Hash(tc.raw)) != tc.cached {
			t.Fatalf("%s: verdict %d, %v, cached %v", tc.name, verdict, err, n.store.Rejected(trust.Hash(tc.raw)))
		}
	}
	if n.view.Load().serial != 3 || n.store.Missed() != nil {
		t.Fatal("serial or missed rotation", n.view.Load().serial, n.store.Missed())
	}
	// A declared length above MaxPushedEnvelope is rejected without reading the body.
	tooLong := func(c net.Conn) error {
		_, err := c.Write(binary.BigEndian.AppendUint32(nil, uint32(core.MaxPushedEnvelope+1)))
		return err
	}
	if verdict, err := pipePush(n, "192.0.2.100", tooLong); err != nil || verdict != pushRejected {
		t.Fatal("over push size limit:", verdict, err)
	}
}

// The second push from one address within 10 s is closed without a verdict.
func TestPushRateLimit(t *testing.T) {
	f := newPushFixture(t)
	raw := f.sign(t, "a1b2c3", 1, f.root)
	if verdict, err := pipePush(f.n, "198.51.100.1", envelopeSender(raw)); err != nil || verdict != pushNotNewer {
		t.Fatal(verdict, err)
	}
	if _, err := pipePush(f.n, "198.51.100.1", envelopeSender(raw)); err == nil {
		t.Fatal("second push within 10 s answered")
	}
	if verdict, err := pipePush(f.n, "198.51.100.2", envelopeSender(raw)); err != nil || verdict != pushNotNewer {
		t.Fatal("other address:", verdict, err)
	}
	var l pushLimiter
	now := time.Now()
	ip := remoteIP(&net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 1})
	if !l.acquire(ip, now) || l.acquire(ip, now.Add(9*time.Second)) {
		t.Fatal("interval")
	}
	l.release()
	if !l.acquire(ip, now.Add(10*time.Second)) {
		t.Fatal("not admitted after 10 s")
	}
	for i := range pushConcurrency - 1 {
		if !l.acquire(remoteIP(&net.TCPAddr{IP: net.IPv4(192, 0, 2, byte(i))}), now) {
			t.Fatal("concurrency below the limit")
		}
	}
	if l.acquire(remoteIP(&net.TCPAddr{IP: net.IPv4(192, 0, 2, 200)}), now) {
		t.Fatal("more than 4 concurrent pushes")
	}
}

// Only members of the stored manifest get a push, once per serial.
func TestPushDue(t *testing.T) {
	f := newPushFixture(t)
	member := f.member.IDHex()
	if !f.n.pushDue(member) || f.n.pushDue(generate(t).IDHex()) || f.n.pushDue(f.n.self) {
		t.Fatal("push targets")
	}
	f.n.pushed.Store(member, uint64(1))
	if f.n.pushDue(member) {
		t.Fatal("pushed twice for one serial")
	}
	f.n.setView(nil, nil)
	f.n.pushed.Clear()
	if f.n.pushDue(member) {
		t.Fatal("push without a manifest")
	}
}
