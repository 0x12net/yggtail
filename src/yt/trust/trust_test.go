package trust

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
)

func key(n byte) ed25519.PrivateKey     { return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, 32)) }
func node(n byte) *keys.MLDSA65Identity { return root(n ^ 0x80) }
func root(n byte) *keys.MLDSA65Identity {
	k, err := keys.NewMLDSA65Identity(bytes.Repeat([]byte{n}, 32))
	if err != nil {
		panic(err)
	}
	return k
}
func signed(t *testing.T, id string, n uint64, roots []keys.RootID, k *keys.MLDSA65Identity) []byte {
	t.Helper()
	m := manifest.Manifest{V: manifest.Version, Network: manifest.Network{ID: id, Serial: n, BaseDomain: "home"}, RootKeys: roots, Nodes: []manifest.Node{{Name: "nas", Key: node(10).IDHex()}}, ACL: []manifest.Rule{}}
	b, err := manifest.Sign(&m, k)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func store(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	if err := Initialize(dir, "a1b2c3", []keys.RootID{root(0).RootID()}); err != nil {
		t.Fatal(err)
	}
	if err := Initialize(dir, "a1b2c3", []keys.RootID{root(1).RootID()}); !errors.Is(err, os.ErrExist) {
		t.Fatalf("reinitialization = %v", err)
	}
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
func TestAcceptanceAndRotation(t *testing.T) {
	s := store(t)
	a, b := root(0).RootID(), root(1).RootID()
	accept := func(n uint64, roots []keys.RootID, signer byte) {
		t.Helper()
		if err := s.Accept(signed(t, "a1b2c3", n, roots, root(signer)), ""); err != nil {
			t.Fatal(err)
		}
	}
	accept(2, []keys.RootID{a}, 0)
	for _, raw := range [][]byte{signed(t, "a1b2c3", 1, []keys.RootID{a}, root(0)), signed(t, "a1b2c3", 2, []keys.RootID{a}, root(0)), signed(t, "d4e5f6", 3, []keys.RootID{a}, root(0))} {
		if err := s.Accept(raw, ""); err == nil || !s.Rejected(Hash(raw)) {
			t.Fatal("accepted rollback or foreign id")
		}
	}
	accept(3, []keys.RootID{a, b}, 0)
	accept(4, []keys.RootID{b}, 1)
	reopened, err := Open(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	state, m, raw := reopened.Snapshot()
	if len(state.RootKeys) != 1 || state.RootKeys[0] != b || m.Network.Serial != 4 || len(raw) == 0 {
		t.Fatal(state, m)
	}
	if err := s.Accept(signed(t, "a1b2c3", 5, []keys.RootID{a}, root(0)), ""); err == nil {
		t.Fatal("accepted removed root")
	}
}
func TestMissedRotation(t *testing.T) {
	s := store(t)
	a, b := root(0).RootID(), root(1).RootID()
	member, stranger := node(10).IDHex(), node(11).IDHex()
	s.now = func() time.Time { return time.Unix(100, 0) }
	raw := signed(t, "a1b2c3", 3, []keys.RootID{b}, root(1))
	if err := s.Accept(raw, member); !errors.Is(err, manifest.ErrUnknownSigner) || s.Missed() != nil {
		t.Fatal("recorded without a manifest", err)
	}
	s.rejected = nil
	if err := s.Accept(signed(t, "a1b2c3", 1, []keys.RootID{a}, root(0)), ""); err != nil {
		t.Fatal(err)
	}
	for _, from := range []string{"", stranger} {
		if err := s.Accept(raw, from); err == nil || s.Missed() != nil {
			t.Fatal("recorded from a non-member", from, err)
		}
	}
	if s.Accept(raw, member) == nil || !s.Rejected(Hash(raw)) {
		t.Fatal("accepted unknown signer")
	}
	missed := s.Missed()
	if missed == nil || missed.Serial != 3 || missed.From != "nas" || len(missed.SignerFPs) != 1 || missed.SignerFPs[0] != keys.RootFingerprint(root(1).RootID()) {
		t.Fatalf("record = %+v", missed)
	}
	if err := s.Accept(signed(t, "a1b2c3", 2, []keys.RootID{a, b}, root(0)), ""); err != nil || s.Missed() != nil {
		t.Fatal("record survived an accepted manifest", err)
	}
	if s.Rejected(Hash(raw)) {
		t.Fatal("cache survived root rotation")
	}
	if err := s.Accept(raw, member); err != nil || s.Missed() != nil {
		t.Fatal(err)
	}
}

// Audit finding S-14: a member's relay of an envelope signed by its own key
// with the highest serial neither outlives the next accepted manifest nor
// hides a genuine record with a lower serial.
func TestMissedRotationUnreachableSerial(t *testing.T) {
	s := store(t)
	a, b := root(0).RootID(), root(1).RootID()
	member := node(10).IDHex()
	if err := s.Accept(signed(t, "a1b2c3", 1, []keys.RootID{a}, root(0)), ""); err != nil {
		t.Fatal(err)
	}
	forged := signed(t, "a1b2c3", math.MaxUint64, []keys.RootID{a}, node(10))
	genuine := signed(t, "a1b2c3", 3, []keys.RootID{b}, root(1))
	if err := s.Accept(forged, member); !errors.Is(err, manifest.ErrUnknownSigner) || s.Missed() == nil || s.Missed().Serial != math.MaxUint64 {
		t.Fatal("forged record:", err, s.Missed())
	}
	if err := s.Accept(genuine, member); !errors.Is(err, manifest.ErrUnknownSigner) || s.Missed().Serial != 3 {
		t.Fatal("lower genuine record not kept:", err, s.Missed())
	}
	for _, raw := range [][]byte{forged, genuine} {
		if s.Accept(raw, member) == nil || s.Missed().Serial != 3 {
			t.Fatal("a later record replaced the lowest:", s.Missed())
		}
	}
	// Any accepted manifest clears the record; a rotation still missed is
	// fetched and recorded again.
	if err := s.Accept(signed(t, "a1b2c3", 2, []keys.RootID{a}, root(0)), ""); err != nil || s.Missed() != nil {
		t.Fatal("record survived an accepted manifest:", err, s.Missed())
	}
	if s.Rejected(Hash(genuine)) {
		t.Fatal("missed rotation is not fetched again")
	}
	if err := s.Accept(genuine, member); !errors.Is(err, manifest.ErrUnknownSigner) || s.Missed() == nil || s.Missed().Serial != 3 {
		t.Fatal("missed rotation not recorded again:", err, s.Missed())
	}
	// Never over push.
	s2 := store(t)
	if err := s2.Accept(signed(t, "a1b2c3", 1, []keys.RootID{a}, root(0)), ""); err != nil {
		t.Fatal(err)
	}
	if err := s2.AcceptPushed(genuine); !errors.Is(err, manifest.ErrUnknownSigner) || s2.Missed() != nil {
		t.Fatal("push recorded:", err, s2.Missed())
	}
}

// A pushed envelope comes from a non-member: an unknown signer is cached but
// never recorded, a later relay by a member still records it, and a serial
// that is not newer is reported as such and not cached.
func TestAcceptPushed(t *testing.T) {
	s := store(t)
	a, b := root(0).RootID(), root(1).RootID()
	if err := s.AcceptPushed(signed(t, "a1b2c3", 2, []keys.RootID{a}, root(0))); err != nil {
		t.Fatal(err)
	}
	old := signed(t, "a1b2c3", 2, []keys.RootID{a}, root(0))
	for range 2 {
		if err := s.AcceptPushed(old); !errors.Is(err, ErrNotNewer) || s.Rejected(Hash(old)) {
			t.Fatal("not newer:", err)
		}
	}
	rotated := signed(t, "a1b2c3", 3, []keys.RootID{b}, root(1))
	if err := s.AcceptPushed(rotated); !errors.Is(err, manifest.ErrUnknownSigner) || s.Rejected(Hash(rotated)) || s.Missed() != nil {
		t.Fatal("unknown signer:", err, s.Missed())
	}
	if err := s.Accept(rotated, node(10).IDHex()); err == nil || s.Missed() == nil || s.Missed().Serial != 3 {
		t.Fatal("member relay after a push not recorded:", err, s.Missed())
	}
	if !s.Rejected(Hash(rotated)) {
		t.Fatal("envelope relayed by a member is fetched again")
	}
}

func TestCacheBounds(t *testing.T) {
	s := store(t)
	now := time.Unix(100, 0)
	s.now = func() time.Time { return now }
	for i := range 65 {
		_ = s.Accept([]byte{byte(i)}, "")
	}
	if s.Rejected(Hash([]byte{0})) || !s.Rejected(Hash([]byte{1})) {
		t.Fatal("cache eviction")
	}
	now = now.Add(24 * time.Hour)
	if s.Rejected(Hash([]byte{1})) {
		t.Fatal("cache expiry")
	}
}
func TestRestartAfterRotation(t *testing.T) {
	s := store(t)
	a, b := root(0).RootID(), root(1).RootID()
	for n, roots := range [][]keys.RootID{{a}, {b}} {
		// The second manifest is signed only by the root it removes.
		if err := s.Accept(signed(t, "a1b2c3", uint64(n+1), roots, root(0)), ""); err != nil {
			t.Fatal(err)
		}
	}
	reopened, err := Open(s.dir)
	if err != nil || reopened.Ignored() != nil {
		t.Fatal(err, reopened.Ignored())
	}
	state, m, _ := reopened.Snapshot()
	if state.RootKeys[0] != b || m == nil || m.Network.Serial != 2 || m.Nodes[0].Key != node(10).IDHex() {
		t.Fatal(state, m)
	}
}
func TestCrashBetweenWrites(t *testing.T) {
	s := store(t)
	a, b := root(0).RootID(), root(1).RootID()
	if err := s.Accept(signed(t, "a1b2c3", 1, []keys.RootID{a}, root(0)), ""); err != nil {
		t.Fatal(err)
	}
	// trust.json of serial 2 is durable, manifest.signed is still serial 1.
	data, _ := json.Marshal(State{V: Version, ID: "a1b2c3", RootKeys: []keys.RootID{b}})
	if err := AtomicWrite(filepath.Join(s.dir, "trust.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	state, m, _ := reopened.Snapshot()
	if state.RootKeys[0] != b || m == nil || m.Network.Serial != 1 {
		t.Fatal(state, m)
	}
	if err := reopened.Accept(signed(t, "a1b2c3", 2, []keys.RootID{b}, root(1)), ""); err != nil {
		t.Fatal(err)
	}
}
func TestFailedManifestWrite(t *testing.T) {
	s := store(t)
	b := root(1).RootID()
	dst := filepath.Join(s.dir, "manifest.signed")
	if err := os.Mkdir(dst, 0700); err != nil {
		t.Fatal(err)
	}
	if err := s.Accept(signed(t, "a1b2c3", 2, []keys.RootID{b}, root(0)), ""); err == nil {
		t.Fatal("write should fail")
	}
	// Memory matches disk: new roots, no manifest.
	if state, m, _ := s.Snapshot(); state.RootKeys[0] != b || m != nil {
		t.Fatal(state, m)
	}
	if err := os.Remove(dst); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	if state, m, _ := reopened.Snapshot(); state.RootKeys[0] != b || m != nil {
		t.Fatal(state, m)
	}
}
func TestIgnoredManifest(t *testing.T) {
	a := root(0).RootID()
	good := signed(t, "a1b2c3", 1, []keys.RootID{a}, root(0))
	for _, raw := range [][]byte{good[:len(good)/2], signed(t, "d4e5f6", 1, []keys.RootID{a}, root(0))} {
		s := store(t)
		if err := os.WriteFile(filepath.Join(s.dir, "manifest.signed"), raw, 0600); err != nil {
			t.Fatal(err)
		}
		reopened, err := Open(s.dir)
		if err != nil || reopened.Ignored() == nil {
			t.Fatal(err)
		}
		if _, m, _ := reopened.Snapshot(); m != nil {
			t.Fatal("pending node has a manifest")
		}
	}
}

// Audit finding I1: a relayed envelope is checked by signature first; an
// unknown signer still records a missed rotation from the id and serial
// alone, without validating the payload.
func TestRelayedSignatureFirst(t *testing.T) {
	s := store(t)
	member := node(10).IDHex()
	if err := s.Accept(signed(t, "a1b2c3", 1, []keys.RootID{root(0).RootID()}, root(0)), ""); err != nil {
		t.Fatal(err)
	}
	invalid := []byte(`{"v":3,"network":{"id":"a1b2c3","serial":5},"nodes":"not a list"}`)
	raw, err := manifest.SignRootEnvelope(invalid, root(1))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Accept(raw, member); !errors.Is(err, manifest.ErrUnknownSigner) {
		t.Fatalf("unknown signer: %v", err)
	}
	if m := s.Missed(); m == nil || m.Serial != 5 || m.From != "nas" {
		t.Fatalf("missed rotation %+v", m)
	}
	// Signed by the trusted root but invalid: a validation error, nothing recorded.
	other, err := manifest.SignRootEnvelope([]byte(`{"v":3,"network":{"id":"a1b2c3","serial":6},"nodes":"x"}`), root(0))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Accept(other, member); err == nil || errors.Is(err, manifest.ErrUnknownSigner) || s.Missed().Serial != 5 {
		t.Fatalf("invalid trusted payload: %v, missed %+v", err, s.Missed())
	}
	// A foreign network id under an unknown signer records nothing.
	s2 := store(t)
	if err := s2.Accept(signed(t, "a1b2c3", 1, []keys.RootID{root(0).RootID()}, root(0)), ""); err != nil {
		t.Fatal(err)
	}
	if err := s2.Accept(signed(t, "ffffff", 9, []keys.RootID{root(1).RootID()}, root(1)), member); !errors.Is(err, manifest.ErrUnknownSigner) || s2.Missed() != nil {
		t.Fatalf("foreign id: %v, missed %+v", err, s2.Missed())
	}
}

// An envelope rejected after a relay stays in the cache: only an entry seen
// solely by push is judged again when a member relays it.
func TestRepeatedRelayHitsCache(t *testing.T) {
	s := store(t)
	member := node(10).IDHex()
	if err := s.Accept(signed(t, "a1b2c3", 1, []keys.RootID{root(0).RootID()}, root(0)), ""); err != nil {
		t.Fatal(err)
	}
	for _, raw := range [][]byte{signed(t, "ffffff", 9, []keys.RootID{root(1).RootID()}, root(1)), signed(t, "a1b2c3", 1, []keys.RootID{root(1).RootID()}, root(1))} {
		if err := s.Accept(raw, member); !errors.Is(err, manifest.ErrUnknownSigner) {
			t.Fatalf("first relay: %v", err)
		}
		if err := s.Accept(raw, member); err == nil || err.Error() != "previously rejected envelope" {
			t.Fatalf("second relay bypassed the cache: %v", err)
		}
	}
	rotated := signed(t, "a1b2c3", 3, []keys.RootID{root(1).RootID()}, root(1))
	if err := s.AcceptPushed(rotated); !errors.Is(err, manifest.ErrUnknownSigner) {
		t.Fatal(err)
	}
	if err := s.Accept(rotated, member); !errors.Is(err, manifest.ErrUnknownSigner) || s.Missed() == nil {
		t.Fatalf("relay after push: %v, %+v", err, s.Missed())
	}
	if err := s.Accept(rotated, member); err == nil || err.Error() != "previously rejected envelope" {
		t.Fatalf("second relay after push bypassed the cache: %v", err)
	}
}

func TestLegacyRootFormatsRejected(t *testing.T) {
	dir := t.TempDir()
	legacy := keys.RootID(keys.PublicHex(key(0)))
	if err := AtomicWrite(filepath.Join(dir, "trust.json"), []byte(`{"v":1,"id":"a1b2c3","root_keys":["`+legacy.String()+`"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("legacy trust state was read as root IDs")
	}
	if err := AtomicWrite(filepath.Join(dir, "trust.json"), []byte(`{"v":2,"id":"a1b2c3","root_keys":["`+root(0).IDHex()+`"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("transitional trust state accepted")
	}

	// Even a v2 trust state with the same textual value cannot make an old
	// Ed25519 manifest envelope acceptable as an ML-DSA root signature.
	if err := os.Remove(filepath.Join(dir, "trust.json")); err != nil {
		t.Fatal(err)
	}
	if err := Initialize(dir, "a1b2c3", []keys.RootID{legacy}); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"network":{"id":"a1b2c3","serial":1}}`)
	old, err := json.Marshal(manifest.Envelope{V: 1, Payload: payload, Sigs: []manifest.Signature{{Key: string(legacy), Sig: ed25519.Sign(key(0), append([]byte("yggtail-manifest-v1\x00"), payload...))}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Accept(old, ""); err == nil {
		t.Fatal("legacy manifest envelope accepted")
	}
}

func TestMissedRotationRequiresValidUnknownSignature(t *testing.T) {
	s := store(t)
	member := node(10).IDHex()
	if err := s.Accept(signed(t, "a1b2c3", 1, []keys.RootID{root(0).RootID()}, root(0)), ""); err != nil {
		t.Fatal(err)
	}
	valid := signed(t, "a1b2c3", 2, []keys.RootID{root(1).RootID()}, root(1))
	e, err := manifest.ParseEnvelope(valid)
	if err != nil {
		t.Fatal(err)
	}
	e.Sigs[0].Sig[0] ^= 1
	forged, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := s.Accept(forged, member); err == nil || s.Missed() != nil {
			t.Fatal("invalid unknown signature recorded as missed rotation", err)
		}
	}
	if err := s.Accept(valid, member); !errors.Is(err, manifest.ErrUnknownSigner) || s.Missed() == nil {
		t.Fatal("valid unknown signature was not recorded", err)
	}
}

// Audit finding P-02: the rollback floor lives in trust.json, so an
// unreadable manifest.signed does not let an older root-signed envelope back
// in, neither by push nor by a member's relay.
func TestFloorSurvivesUnreadableManifest(t *testing.T) {
	s := store(t)
	a := root(0).RootID()
	member := node(10).IDHex()
	old := signed(t, "a1b2c3", 2, []keys.RootID{a}, root(0))
	if err := s.Accept(old, ""); err != nil {
		t.Fatal(err)
	}
	latest := signed(t, "a1b2c3", 5, []keys.RootID{a}, root(0))
	if err := s.Accept(latest, ""); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.dir, "manifest.signed"), []byte("{corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	open := func() *Store {
		t.Helper()
		r, err := Open(s.dir)
		if err != nil || r.Ignored() == nil {
			t.Fatal(err, r.Ignored())
		}
		if state, m, _ := r.Snapshot(); m != nil || state.Serial != 5 || state.Hash != Hash(latest) {
			t.Fatalf("state %+v, manifest %v", state, m)
		}
		return r
	}
	r := open()
	if err := r.AcceptPushed(old); !errors.Is(err, ErrNotNewer) {
		t.Fatalf("push of an old envelope: %v", err)
	}
	if err := r.Accept(old, member); !errors.Is(err, ErrNotNewer) {
		t.Fatalf("gossip of an old envelope: %v", err)
	}
	// Another envelope with the floor's serial is not the committed one.
	other := signed(t, "a1b2c3", 5, []keys.RootID{a, root(1).RootID()}, root(0))
	if err := r.Accept(other, member); !errors.Is(err, ErrNotNewer) {
		t.Fatalf("other envelope at the floor: %v", err)
	}
	// The committed envelope itself restores the manifest, once.
	r = open()
	if err := r.AcceptPushed(latest); err != nil {
		t.Fatal(err)
	}
	if err := r.AcceptPushed(latest); !errors.Is(err, ErrNotNewer) {
		t.Fatalf("second acceptance of the floor: %v", err)
	}
	if err := r.Accept(signed(t, "a1b2c3", 6, []keys.RootID{a}, root(0)), member); err != nil {
		t.Fatal(err)
	}
}

// A crash after trust.json of serial 2 is written leaves manifest 1 loaded:
// the floor refuses serial 1 and other serial-2 envelopes, and still takes
// the committed serial-2 envelope again.
func TestFloorAfterCrashBetweenWrites(t *testing.T) {
	s := store(t)
	a := root(0).RootID()
	first := signed(t, "a1b2c3", 1, []keys.RootID{a}, root(0))
	if err := s.Accept(first, ""); err != nil {
		t.Fatal(err)
	}
	second := signed(t, "a1b2c3", 2, []keys.RootID{a}, root(0))
	data, _ := json.Marshal(State{V: Version, ID: "a1b2c3", RootKeys: []keys.RootID{a}, Serial: 2, Hash: Hash(second)})
	if err := AtomicWrite(filepath.Join(s.dir, "trust.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	r, err := Open(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, m, _ := r.Snapshot(); m == nil || m.Network.Serial != 1 {
		t.Fatal(m)
	}
	for _, raw := range [][]byte{first, signed(t, "a1b2c3", 2, []keys.RootID{a, root(1).RootID()}, root(0))} {
		if err := r.AcceptPushed(raw); !errors.Is(err, ErrNotNewer) {
			t.Fatalf("below or beside the floor: %v", err)
		}
	}
	if err := r.Accept(second, node(10).IDHex()); err != nil {
		t.Fatal(err)
	}
}

func TestInitializeAtSetsFloor(t *testing.T) {
	dir := t.TempDir()
	a := root(0).RootID()
	raw := signed(t, "a1b2c3", 7, []keys.RootID{a}, root(0))
	if err := InitializeAt(dir, "a1b2c3", []keys.RootID{a}, 7, raw); err != nil {
		t.Fatal(err)
	}
	// The joined node never got to store the manifest, or lost it.
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	old := signed(t, "a1b2c3", 3, []keys.RootID{a}, root(0))
	if err := s.AcceptPushed(old); !errors.Is(err, ErrNotNewer) {
		t.Fatalf("old envelope below the join floor: %v", err)
	}
	if err := s.AcceptPushed(raw); err != nil {
		t.Fatalf("the floor envelope itself: %v", err)
	}
}
