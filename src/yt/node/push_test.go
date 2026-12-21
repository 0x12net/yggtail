package node

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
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
	// Probes (serial 0) only signal the route; announcements go to haves.
	// Late probes cannot fill haves and crowd out the announcement (D-15).
	routed, haves := make(chan struct{}, 1), make(chan offer, 8)
	member.SetExtHandler(func(_ ed25519.PublicKey, sub byte, data []byte) {
		var o offer
		if sub != ext.ManifestHave || json.Unmarshal(data, &o) != nil {
			return
		}
		if o.Serial == 0 {
			select {
			case routed <- struct{}{}:
			default:
			}
			return
		}
		select {
		case haves <- o:
		default:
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
	for deadline := time.Now().Add(30 * time.Second); len(routed) == 0; time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no route to the member")
		}
		_ = n.core.SendExt(f.member.NodeBytes(), ext.ManifestHave, []byte(`{"serial":0,"hash":"probe"}`))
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
	// The deadline only bounds a broken build.
	select {
	case o := <-haves:
		if o.Serial != 2 || o.Hash != trust.Hash(raw) {
			t.Fatal("announced", o)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("accepted manifest not announced")
	}
	// The same push again is not newer; it comes from another network.
	if verdict, err := pipePush(n, "198.51.100.2", envelopeSender(raw)); err != nil || verdict != pushNotNewer {
		t.Fatal("repeat:", verdict, err)
	}
}

// variantOf adds a well-formed signature entry of an unknown signer to raw:
// same payload and trusted signature, other envelope bytes (D-20).
func variantOf(t *testing.T, raw []byte) []byte {
	t.Helper()
	e, err := manifest.ParseManifestEnvelope(raw)
	if err != nil {
		t.Fatal(err)
	}
	pub := make([]byte, 1952)
	if _, err := rand.Read(pub); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(pub)
	e.Sigs = append(e.Sigs, manifest.Signature{Key: hex.EncodeToString(sum[:]), Pub: pub, Sig: make([]byte, keys.MLDSA65SignatureSize)})
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPushVerdicts(t *testing.T) {
	f := newPushFixture(t)
	n := f.n
	current := f.sign(t, "a1b2c3", 3, f.root)
	pad := strings.Repeat("x", manifest.MaxPayload)
	payload := []byte(`{"pad":"` + pad + `"}`)
	signature, err := f.root.Sign(manifest.ManifestContext, payload)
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
		{"newer", current, pushAccepted, false},
		{"older", f.sign(t, "a1b2c3", 2, f.root), pushNotNewer, false},
		{"variant of the current", variantOf(t, current), pushNotNewer, false},
		{"foreign signature", f.sign(t, "a1b2c3", 4, generateRoot(t)), pushRejected, false},
		{"wrong id", f.sign(t, "d4e5f6", 5, f.root), pushRejected, true},
		{"oversized", oversized, pushRejected, true},
	} {
		verdict, err := pipePush(n, fmt.Sprintf("10.0.%d.1", i), envelopeSender(tc.raw))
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
	if verdict, err := pipePush(n, "10.0.100.1", tooLong); err != nil || verdict != pushRejected {
		t.Fatal("over push size limit:", verdict, err)
	}
}

// The second push from one source network within 10 s is closed without a
// verdict; a source is an IPv4 address or an IPv6 /64.
func TestPushRateLimit(t *testing.T) {
	f := newPushFixture(t)
	raw := f.sign(t, "a1b2c3", 1, f.root)
	if verdict, err := pipePush(f.n, "198.51.100.1", envelopeSender(raw)); err != nil || verdict != pushNotNewer {
		t.Fatal(verdict, err)
	}
	if _, err := pipePush(f.n, "198.51.100.1", envelopeSender(raw)); err == nil {
		t.Fatal("second push from one address within 10 s answered")
	}
	// Another node of the same LAN or office range is a source of its own.
	if verdict, err := pipePush(f.n, "198.51.100.2", envelopeSender(raw)); err != nil || verdict != pushNotNewer {
		t.Fatal("other address of the /24:", verdict, err)
	}
	var l pushLimiter
	now := time.Now()
	ip := remoteIP(&net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 1})
	// A connection without a prefix records nothing for its network.
	if !l.admit(ip, now) || !l.admit(netip.MustParseAddr("2001:db8::ffff:1"), now) {
		t.Fatal("a silent connection locked its /64")
	}
	if !l.pushed(ip, now) || l.pushed(netip.MustParseAddr("2001:db8::2"), now.Add(time.Second)) ||
		l.admit(netip.MustParseAddr("2001:db8::ffff:1"), now.Add(9*time.Second)) {
		t.Fatal("interval per /64")
	}
	if !l.admit(netip.MustParseAddr("2001:db8:0:1::1"), now) {
		t.Fatal("another /64 refused")
	}
	if !l.admit(ip, now.Add(10*time.Second)) {
		t.Fatal("not admitted after 10 s")
	}
	if remoteIP(&net.TCPAddr{IP: net.ParseIP("::ffff:192.0.2.7")}) != netip.MustParseAddr("192.0.2.7") ||
		pushSource(netip.MustParseAddr("192.0.2.7")) != netip.MustParsePrefix("192.0.2.7/32") ||
		pushSource(netip.MustParseAddr("fe80::1%eth0")) == pushSource(netip.MustParseAddr("fe80::2%eth0")) ||
		pushSource(netip.MustParseAddr("2001:db8::1")) != pushSource(netip.MustParseAddr("2001:db8::2")) {
		t.Fatal("IPv4 source network")
	}
	for range pushConcurrency {
		if !l.slot() {
			t.Fatal("concurrency below the limit")
		}
	}
	if l.slot() {
		t.Fatal("more than 4 concurrent pushes")
	}
	l.release()
	if !l.slot() {
		t.Fatal("released slot not reusable")
	}
}

// Connections that never send the length prefix hold no concurrency slot:
// four silent sources do not refuse a fifth push (S-03), and a silent
// connection is closed after pushPrefixTimeout.
func TestPushSilentSources(t *testing.T) {
	f := newPushFixture(t)
	raw := f.sign(t, "a1b2c3", 1, f.root)
	var silent sync.WaitGroup
	start := time.Now()
	for i := range pushConcurrency {
		client, server := net.Pipe()
		defer client.Close()
		silent.Go(func() {
			defer server.Close()
			f.n.receivePush(server, &net.TCPAddr{IP: net.ParseIP(fmt.Sprintf("2001:db8:%x::1", i+1)), Port: 23235})
		})
	}
	time.Sleep(100 * time.Millisecond)
	if verdict, err := pipePush(f.n, "2001:db8:ff::1", envelopeSender(raw)); err != nil || verdict != pushNotNewer {
		t.Fatal("fifth push:", verdict, err)
	}
	silent.Wait()
	if d := time.Since(start); d < pushPrefixTimeout || d > pushPrefixTimeout+2*time.Second {
		t.Fatal("silent connections closed after", d)
	}
}

// A push whose body trickles loses its slot after about pushBodyGrace
// instead of the whole exchange: four trickling sources do not keep a fifth
// push out for long (D-10).
func TestPushTricklingSources(t *testing.T) {
	f := newPushFixture(t)
	raw := f.sign(t, "a1b2c3", 1, f.root)
	var trickling sync.WaitGroup
	start := time.Now()
	for i := range pushConcurrency {
		client, server := net.Pipe()
		defer client.Close()
		trickling.Go(func() {
			defer server.Close()
			f.n.receivePush(server, &net.TCPAddr{IP: net.ParseIP(fmt.Sprintf("2001:db8:%x::1", i+1)), Port: 23235})
		})
		go func() {
			// The largest envelope, one byte at a time.
			if _, err := client.Write(binary.BigEndian.AppendUint32(nil, uint32(core.MaxPushedEnvelope))); err != nil {
				return
			}
			for {
				time.Sleep(100 * time.Millisecond)
				if _, err := client.Write([]byte{0}); err != nil {
					return
				}
			}
		}()
	}
	for deadline := time.Now().Add(pushBodyGrace); ; time.Sleep(time.Millisecond) {
		f.n.pushes.mu.Lock()
		active := f.n.pushes.active
		f.n.pushes.mu.Unlock()
		if active == pushConcurrency {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the trickling pushes did not take their slots")
		}
	}
	if _, err := pipePush(f.n, "2001:db8:ff::1", envelopeSender(raw)); err == nil {
		t.Fatal("a fifth push got a slot while four were taken")
	}
	trickling.Wait()
	if d := time.Since(start); d > pushBodyGrace+time.Second {
		t.Fatal("trickling pushes held their slots for", d)
	}
	if verdict, err := pipePush(f.n, "2001:db8:fe::1", envelopeSender(raw)); err != nil || verdict != pushNotNewer {
		t.Fatal("push after the trickling ones:", verdict, err)
	}
}

// A body is due at the pace of pushBodyRate after pushBodyGrace, so the
// largest envelope fits in the whole exchange.
func TestPushBodyDeadline(t *testing.T) {
	start := time.Unix(1000, 0)
	if got := pushBodyDeadline(start, 0); got.Sub(start) < pushBodyGrace || got.Sub(start) > pushBodyGrace+time.Millisecond {
		t.Fatal("first byte due after", got.Sub(start))
	}
	if got := pushBodyDeadline(start, pushBodyRate); got.Sub(start) < pushBodyGrace+time.Second {
		t.Fatal("one second of body due after", got.Sub(start))
	}
	if got := pushBodyDeadline(start, core.MaxPushedEnvelope-1); got.Sub(start)+pushPrefixTimeout > core.ManifestPushTimeout {
		t.Fatal("the largest envelope at the minimum pace does not fit the exchange:", got.Sub(start))
	}
}

// deadlineConn returns chunk bytes per read and records read deadlines.
type deadlineConn struct {
	net.Conn
	chunk     int
	deadlines []time.Time
}

func (c *deadlineConn) Read(b []byte) (int, error) { return min(c.chunk, len(b)), nil }
func (c *deadlineConn) SetReadDeadline(t time.Time) error {
	c.deadlines = append(c.deadlines, t)
	return nil
}

// Each body read is due later by what the previous reads brought, and never
// after the end of the exchange.
func TestPacedConnDeadlines(t *testing.T) {
	start := time.Unix(1000, 0)
	end := start.Add(5 * time.Second)
	conn := &deadlineConn{chunk: pushBodyRate / 2}
	paced := &pacedConn{Conn: conn, start: start, end: end}
	buf := make([]byte, pushBodyRate)
	for range 10 {
		if _, err := paced.Read(buf); err != nil {
			t.Fatal(err)
		}
	}
	for i, due := range conn.deadlines {
		want := start.Add(pushBodyGrace + time.Duration(i*conn.chunk+1)*time.Second/pushBodyRate)
		if want.After(end) {
			want = end
		}
		if !due.Equal(want) {
			t.Fatalf("read %d due at %v, want %v", i, due.Sub(start), want.Sub(start))
		}
	}
	if last := conn.deadlines[len(conn.deadlines)-1]; !last.Equal(end) {
		t.Fatal("the deadline passed the end of the exchange:", last.Sub(start))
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

// A neighbor that relays another envelope of the accepted payload is honest:
// its request ends without a failure; a refused envelope still costs its turn.
func TestRelayedVariantNotPenalized(t *testing.T) {
	f := newPushFixture(t)
	n := f.n
	key := f.member.IDHex()
	_, _, current := n.store.Snapshot()
	now := time.Now()
	n.requests[key] = &request{}
	n.acceptRelayed(variantOf(t, current), key, now)
	if _, failed := n.failed[key]; failed || n.requests[key] != nil {
		t.Fatalf("variant of the accepted payload: failed %v, request %v", failed, n.requests[key])
	}
	n.requests[key] = &request{}
	n.acceptRelayed(f.sign(t, "d4e5f6", 2, f.root), key, now)
	if n.failed[key] != now || n.requests[key] != nil {
		t.Fatal("a refused relay did not cost the neighbor its turn")
	}
}
